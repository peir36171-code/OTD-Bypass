-- googlevideo-shadow.lua
--
-- Shadow-only monitor for large, continuous incoming TCP streams to
-- googlevideo.com. It never sends, drops, modifies, marks or resets packets
-- and never cuts off the desync instance: every path returns VERDICT_PASS. After a
-- decision it only ignores further packets through its own state. The only
-- side effects are per-connection lua_state, a bounded in-memory baseline
-- table and one structured journal line per emitted decision.
--
-- Important visibility limit: pinned Lua/winws2 does not expose the HTTP
-- request path inside TLS. This file therefore never claims to see
-- GET /videoplayback. It uses a conservative proxy instead:
--   ServerHello -> outgoing TLS application-data burst -> large continuous
--   incoming stream.
--
-- Standalone integration sketch (not wired in this phase):
--   --lua-init=@{LUA}zapret-lib.lua
--   --lua-init=@{LUA}zapret-antidpi.lua
--   --lua-init=@{LUA}googlevideo-shadow.lua
-- and, only after the runtime facts in the Rust module documentation are
-- proven, invoke googlevideo_shadow with dir=any for TCP/443 googlevideo
-- connections in a way that does not steal the connection from the existing
-- desync profile and does not restrict observation to tls_client_hello.
--
-- Journal lines contain counters and endpoint metadata only. Payload bytes,
-- TLS contents and request paths are never logged or stored.

local VERSION = 1

local QUAL_BYTES = 192 * 1024
local QUAL_PACKETS = 48
local QUAL_MAX_DURATION_S = 30
local QUAL_TOTAL_DEADLINE_S = 45
local MAX_QUAL_RESETS = 3
local SMALL_CANDIDATE_BYTES = 32 * 1024
local SMALL_CANDIDATE_PACKETS = 16
local MAX_GAP_S = 1.0
local MAX_GAPS_GT_250MS = 5
local MAX_GAPS_GT_500MS = 2

local MEASURE_MIN_DURATION_S = 4
local MEASURE_MAX_DURATION_S = 8
local MEASURE_DECISION_MAX_DURATION_S = 9
local MEASURE_MIN_PACKETS = 24
local MEASURE_FAST_BYTES = 768 * 1024
local MEASURE_MIN_HEALTHY_DURATION_S = 1

local SUSPECT_MAX_RATE = 96 * 1024
local DROP_SUSPECT_MAX_RATE = 48 * 1024
local HEALTHY_MIN_RATE = 1024 * 1024
local BASELINE_RATIO = 8
local BASELINE_MIN_COUNT = 2
local BASELINE_WINDOW_S = 900
local BASELINE_MAX_KEYS = 256
local BASELINE_MAX_OBSERVATIONS = 8
local DROP_MIN_QUAL_RATE = 1536 * 1024
local DROP_RATIO = 24

local REQUEST_PROXY_MIN_TOTAL = 512
local REQUEST_PROXY_MIN_PACKET = 128
local NEW_REQUEST_BURST_BYTES = 256
local PRE_REQUEST_MAX_BYTES = 64 * 1024
local PRE_REQUEST_MAX_PACKETS = 32
-- One decision per connection: after finalize the monitor only ignores
-- further packets through its own state and always returns VERDICT_PASS.

local baselines = {}
local baseline_key_count = 0
local event_sequence = 0
local suppressed_abstains = 0
local suppressed_events = 0
local event_window_started_at = 0
local event_window_count = 0

local function round_nonnegative(value)
    if type(value) ~= "number" or value ~= value or value <= 0 then
        return 0
    end
    if value == math.huge then
        return 0
    end
    return math.floor(value + 0.5)
end

local function normalize_googlevideo_hostname(hostname)
    if type(hostname) ~= "string" or hostname == "" then
        return nil
    end
    hostname = string.lower(hostname)
    hostname = string.gsub(hostname, "%.$", "")
    if #hostname > 253 or not string.match(hostname, "^[a-z0-9%.%-]+$") then
        return nil
    end
    if string.find(hostname, "..", 1, true) then
        return nil
    end
    if hostname == "googlevideo.com" or string.sub(hostname, -16) == ".googlevideo.com" then
        return hostname
    end
    return nil
end

local function hostname_is_known_non_googlevideo(hostname)
    return type(hostname) == "string" and hostname ~= ""
        and normalize_googlevideo_hostname(hostname) == nil
end

local function seq_diff(a, b)
    local diff = u32add(a, -b)
    if diff >= 2147483648 then
        diff = diff - 4294967296
    end
    return diff
end

local function now_dt(desync)
    local track = desync.track
    local dt = track and track.pos and tonumber(track.pos.dt)
    if dt ~= nil then
        return dt, "track_pos_dt"
    end
    return nil, "unavailable"
end

local function server_endpoint(desync)
    local dis = desync.dis
    local tcp = dis.tcp
    local port = desync.outgoing and tcp.th_dport or tcp.th_sport
    local ip_binary
    if desync.outgoing then
        ip_binary = (dis.ip and dis.ip.ip_dst) or (dis.ip6 and dis.ip6.ip6_dst)
    else
        ip_binary = (dis.ip and dis.ip.ip_src) or (dis.ip6 and dis.ip6.ip6_src)
    end
    if not ip_binary and desync.target then
        ip_binary = desync.target.ip or desync.target.ip6
    end
    if not ip_binary or not port or not ntop then
        return nil, port
    end
    local ok, dst = pcall(ntop, ip_binary)
    if not ok or type(dst) ~= "string" or dst == "" or string.find(dst, "%s") then
        return nil, port
    end
    return dst, port
end

local function tls_record_type(payload)
    if #payload < 5 or payload:byte(2) ~= 3 or payload:byte(3) > 4 then
        return nil
    end
    local record_len = payload:byte(4) * 256 + payload:byte(5)
    if record_len == 0 or record_len > 18432 then
        return nil
    end
    return payload:byte(1)
end

local function is_client_hello(desync, payload)
    if desync.l7payload == "tls_client_hello" then
        return true
    end
    local data = desync.reasm_data or payload
    return tls_record_type(data) == 0x16 and #data >= 6 and data:byte(6) == 1
end

local function is_server_hello(desync, payload)
    if desync.l7payload == "tls_server_hello" then
        return true
    end
    local data = desync.reasm_data or payload
    return tls_record_type(data) == 0x16 and #data >= 6 and data:byte(6) == 2
end

local function is_tls_app_data(payload)
    return tls_record_type(payload) == 0x17
end

local function baseline_key(state)
    if not state.hostname or not state.dst or not state.dst_port then
        return nil
    end
    return state.hostname .. "|" .. state.dst .. "|" .. tostring(state.dst_port)
end

local function prune_baseline_entry(key, now_wall)
    local entry = baselines[key]
    if not entry then
        return nil
    end
    local kept = {}
    for _, observation in ipairs(entry.observations) do
        if now_wall - observation.at <= BASELINE_WINDOW_S then
            kept[#kept + 1] = observation
        end
    end
    if #kept == 0 then
        baselines[key] = nil
        baseline_key_count = baseline_key_count - 1
        return nil
    end
    entry.observations = kept
    return entry
end

local function prune_all_baselines(now_wall)
    local keys = {}
    for key in pairs(baselines) do
        keys[#keys + 1] = key
    end
    for _, key in ipairs(keys) do
        prune_baseline_entry(key, now_wall)
    end
end

local function baseline_summary(state, now_wall)
    local key = baseline_key(state)
    if not key then
        return 0, 0, 0, 0
    end
    local entry = prune_baseline_entry(key, now_wall)
    if not entry then
        return 0, 0, 0, 0
    end
    local rates = {}
    local max_rate = 0
    local newest_at = 0
    for _, observation in ipairs(entry.observations) do
        rates[#rates + 1] = observation.rate
        if observation.rate > max_rate then
            max_rate = observation.rate
        end
        if observation.at > newest_at then
            newest_at = observation.at
        end
    end
    table.sort(rates)
    local median = 0
    if #rates > 0 then
        local middle = math.floor((#rates + 1) / 2)
        if #rates % 2 == 1 then
            median = rates[middle]
        else
            median = (rates[middle] + rates[middle + 1]) / 2
        end
    end
    local age = now_wall - newest_at
    if age < 0 then
        age = 0
    end
    return #rates, median, max_rate, age
end

local function record_baseline(state, rate, now_wall)
    if rate < HEALTHY_MIN_RATE then
        return
    end
    local key = baseline_key(state)
    if not key then
        return
    end
    prune_all_baselines(now_wall)
    local entry = baselines[key]
    if not entry then
        if baseline_key_count >= BASELINE_MAX_KEYS then
            local oldest_key, oldest_seen
            for candidate_key, candidate in pairs(baselines) do
                if oldest_seen == nil or candidate.last_seen < oldest_seen then
                    oldest_key, oldest_seen = candidate_key, candidate.last_seen
                end
            end
            if oldest_key then
                baselines[oldest_key] = nil
                baseline_key_count = baseline_key_count - 1
            end
        end
        entry = { observations = {}, last_seen = now_wall }
        baselines[key] = entry
        baseline_key_count = baseline_key_count + 1
    end
    entry.observations[#entry.observations + 1] = { rate = rate, at = now_wall }
    while #entry.observations > BASELINE_MAX_OBSERVATIONS do
        table.remove(entry.observations, 1)
    end
    entry.last_seen = now_wall
end

local function new_state(hostname, dst, dst_port, now, time_source)
    return {
        hostname = hostname,
        dst = dst,
        dst_port = dst_port,
        cycle = 1,
        phase = "handshake",
        created_dt = now,
        time_source = time_source,
        client_hello_seen = false,
        server_hello_seen = false,
        server_hello_dt = nil,
        request_proxy_seen = false,
        request_proxy_dt = nil,
        finished_proxy_seen = false,
        outgoing_app_started = false,
        outgoing_app_bytes = 0,
        outgoing_app_packets = 0,
        outgoing_app_max_packet = 0,
        outgoing_app_bytes_after_proxy = 0,
        outgoing_new_request_bursts = 0,
        pre_server_hello_in_bytes = 0,
        pre_request_in_bytes = 0,
        pre_request_in_packets = 0,
        incoming_data_bytes_total = 0,
        incoming_data_packets_total = 0,
        incoming_packet_min = nil,
        incoming_packet_max = 0,
        qual_bytes = 0,
        qual_packets = 0,
        qual_start_dt = nil,
        qual_end_dt = nil,
        qual_rate = 0,
        measure_bytes = 0,
        measure_packets = 0,
        measure_start_dt = nil,
        last_in_data_dt = nil,
        max_gap_s = 0,
        gaps_gt_250ms = 0,
        gaps_gt_500ms = 0,
        gaps_gt_1000ms = 0,
        reset_count = 0,
        tail_gap_s = 0,
        in_seq_max_end = nil,
        retrans_packets = 0,
        retrans_bytes = 0,
        seq_gap_events = 0,
        seq_gap_bytes = 0,
        zero_window_acks = 0,
        replay_packets = 0,
        decided = false,
        decision_dt = nil,
        decision_reason = nil,
    }
end

local function reset_qualification_candidate(state)
    state.qual_bytes = 0
    state.qual_packets = 0
    state.qual_start_dt = nil
    state.qual_end_dt = nil
    state.qual_rate = 0
    state.last_in_data_dt = nil
    state.max_gap_s = 0
    state.gaps_gt_250ms = 0
    state.gaps_gt_500ms = 0
    state.gaps_gt_1000ms = 0
    state.tail_gap_s = 0
    state.reset_count = state.reset_count + 1
end

local function record_gap(state, gap_s)
    if gap_s > state.max_gap_s then
        state.max_gap_s = gap_s
    end
    if gap_s > 0.25 then
        state.gaps_gt_250ms = state.gaps_gt_250ms + 1
    end
    if gap_s > 0.5 then
        state.gaps_gt_500ms = state.gaps_gt_500ms + 1
    end
    if gap_s > MAX_GAP_S then
        state.gaps_gt_1000ms = state.gaps_gt_1000ms + 1
    end
end

local function rate_bytes_per_second(bytes, duration_s)
    if bytes <= 0 then
        return 0
    end
    if duration_s < 0.05 then
        duration_s = 0.05
    end
    return bytes / duration_s
end

local function should_emit(state, decision, reason)
    if not state.hostname or not state.dst or not state.dst_port then
        return false
    end
    if decision == "suspect" or reason == "healthy_fast_flow" then
        return true
    end
    if reason == "qualification_reset_limit"
        or reason == "qualification_timeout"
        or reason == "intermittent_flow_pauses"
        or reason == "pause_or_gap_during_measurement" then
        return true
    end
    return state.measure_bytes > 0
        or state.qual_bytes >= SMALL_CANDIDATE_BYTES
        or state.incoming_data_bytes_total >= SMALL_CANDIDATE_BYTES
        or state.incoming_data_packets_total >= SMALL_CANDIDATE_PACKETS
end

local function emit_line(line, decision)
    local now_wall = os.time()
    if now_wall - event_window_started_at >= 60 then
        event_window_started_at = now_wall
        event_window_count = 0
    end
    local cap = decision == "suspect" and 300 or 180
    if event_window_count >= cap then
        suppressed_events = suppressed_events + 1
        return false
    end
    event_window_count = event_window_count + 1
    if print then
        print(line)
    elseif DLOG then
        DLOG(line)
    end
    return true
end

local function finalize(state, decision, reason, now)
    if state.decided then
        return
    end
    state.decided = true
    state.phase = "cooldown"
    state.decision_dt = now
    state.decision_reason = reason

    local qual_duration_s = 0
    if state.qual_start_dt ~= nil then
        qual_duration_s = (state.qual_end_dt or now) - state.qual_start_dt
        if qual_duration_s < 0 then
            qual_duration_s = 0
        end
    end
    local qual_total_duration_s = 0
    if state.request_proxy_dt ~= nil then
        qual_total_duration_s = (state.qual_end_dt or now) - state.request_proxy_dt
        if qual_total_duration_s < 0 then
            qual_total_duration_s = 0
        end
    end
    local qual_rate = state.qual_rate
    if qual_rate == 0 and state.qual_bytes > 0 then
        qual_rate = rate_bytes_per_second(state.qual_bytes, qual_duration_s)
    end

    local measure_duration_s = 0
    if state.measure_start_dt ~= nil then
        measure_duration_s = now - state.measure_start_dt
        if measure_duration_s < 0 then
            measure_duration_s = 0
        end
    end
    local measure_rate = rate_bytes_per_second(state.measure_bytes, measure_duration_s)
    local now_wall = os.time()
    local baseline_count, baseline_median, baseline_max, baseline_age =
        baseline_summary(state, now_wall)

    if should_emit(state, decision, reason) then
        event_sequence = event_sequence + 1
        local line = string.format(
            "googlevideo_shadow v=%d event=decision id=%d decision=%s reason=%s "
                .. "hostname=%s dst=%s dst_port=%d cycle=%d "
                .. "qual_bytes=%d qual_packets=%d qual_duration_ms=%d qual_rate_bytes_s=%d qual_total_duration_ms=%d "
                .. "measure_bytes=%d measure_packets=%d measure_duration_ms=%d measure_rate_bytes_s=%d "
                .. "incoming_bytes_total=%d incoming_packets_total=%d incoming_packet_min=%d incoming_packet_max=%d "
                .. "max_gap_ms=%d gaps_gt_250ms=%d gaps_gt_500ms=%d gaps_gt_1000ms=%d reset_count=%d tail_gap_ms=%d "
                .. "retrans_packets=%d retrans_bytes=%d seq_gap_events=%d seq_gap_bytes=%d "
                .. "outgoing_request_bytes=%d outgoing_request_packets=%d outgoing_app_bytes_after_proxy=%d "
                .. "outgoing_new_request_bursts=%d zero_window_acks=%d replay_packets=%d "
                .. "pre_request_in_bytes=%d pre_request_in_packets=%d "
                .. "baseline_count=%d baseline_median_rate_bytes_s=%d baseline_max_rate_bytes_s=%d baseline_newest_age_s=%d "
                .. "suppressed_abstains=%d suppressed_events=%d time_source=%s",
            VERSION,
            event_sequence,
            decision,
            reason,
            state.hostname,
            state.dst,
            state.dst_port,
            state.cycle,
            round_nonnegative(state.qual_bytes),
            round_nonnegative(state.qual_packets),
            round_nonnegative(qual_duration_s * 1000),
            round_nonnegative(qual_rate),
            round_nonnegative(qual_total_duration_s * 1000),
            round_nonnegative(state.measure_bytes),
            round_nonnegative(state.measure_packets),
            round_nonnegative(measure_duration_s * 1000),
            round_nonnegative(measure_rate),
            round_nonnegative(state.incoming_data_bytes_total),
            round_nonnegative(state.incoming_data_packets_total),
            round_nonnegative(state.incoming_packet_min or 0),
            round_nonnegative(state.incoming_packet_max),
            round_nonnegative(state.max_gap_s * 1000),
            round_nonnegative(state.gaps_gt_250ms),
            round_nonnegative(state.gaps_gt_500ms),
            round_nonnegative(state.gaps_gt_1000ms),
            round_nonnegative(state.reset_count),
            round_nonnegative(state.tail_gap_s * 1000),
            round_nonnegative(state.retrans_packets),
            round_nonnegative(state.retrans_bytes),
            round_nonnegative(state.seq_gap_events),
            round_nonnegative(state.seq_gap_bytes),
            round_nonnegative(state.outgoing_app_bytes),
            round_nonnegative(state.outgoing_app_packets),
            round_nonnegative(state.outgoing_app_bytes_after_proxy),
            round_nonnegative(state.outgoing_new_request_bursts),
            round_nonnegative(state.zero_window_acks),
            round_nonnegative(state.replay_packets),
            round_nonnegative(state.pre_request_in_bytes),
            round_nonnegative(state.pre_request_in_packets),
            round_nonnegative(baseline_count),
            round_nonnegative(baseline_median),
            round_nonnegative(baseline_max),
            round_nonnegative(baseline_age),
            round_nonnegative(suppressed_abstains),
            round_nonnegative(suppressed_events),
            state.time_source or "unknown"
        )
        emit_line(line, decision)
    else
        suppressed_abstains = suppressed_abstains + 1
    end

    if reason == "healthy_fast_flow"
        and measure_duration_s >= MEASURE_MIN_HEALTHY_DURATION_S then
        record_baseline(state, measure_rate, now_wall)
    end
end

local function contamination_reason(state)
    if state.seq_gap_events > 0 then
        return "seq_gap_or_out_of_order"
    end
    if state.replay_packets > 0 and (state.phase == "qualify" or state.phase == "measure") then
        return "replay_or_reasm_contamination"
    end
    if state.zero_window_acks > 0 then
        return "receiver_window_closed"
    end
    if state.outgoing_new_request_bursts > 0 then
        return "multiple_request_bursts"
    end
    local counted_bytes = state.qual_bytes + state.measure_bytes
    local counted_packets = state.qual_packets + state.measure_packets
    if counted_bytes > 0 and state.retrans_bytes > counted_bytes * 0.05 then
        return "retransmission_contamination"
    end
    if counted_packets > 0 and state.retrans_packets > counted_packets * 0.10 then
        return "retransmission_contamination"
    end
    return nil
end

local function evaluate_measurement(state, now)
    local contaminated = contamination_reason(state)
    if contaminated then
        finalize(state, "abstain", contaminated, now)
        return
    end
    local duration_s = now - (state.measure_start_dt or now)
    if duration_s < 0 then
        duration_s = 0
    end
    local qual_end_dt = state.qual_end_dt or now
    local qual_duration_s = qual_end_dt - (state.qual_start_dt or qual_end_dt)
    local qual_total_duration_s = qual_end_dt - (state.request_proxy_dt or qual_end_dt)
    if state.gaps_gt_1000ms > 0 or state.max_gap_s > MAX_GAP_S
        or state.tail_gap_s > MAX_GAP_S then
        finalize(state, "abstain", "pause_or_gap_during_measurement", now)
        return
    end
    if state.gaps_gt_500ms > MAX_GAPS_GT_500MS
        or state.gaps_gt_250ms > MAX_GAPS_GT_250MS then
        finalize(state, "abstain", "intermittent_flow_pauses", now)
        return
    end
    if state.reset_count > MAX_QUAL_RESETS then
        finalize(state, "abstain", "qualification_reset_limit", now)
        return
    end
    if qual_duration_s > QUAL_MAX_DURATION_S
        or qual_total_duration_s > QUAL_TOTAL_DEADLINE_S then
        finalize(state, "abstain", "qualification_timeout", now)
        return
    end
    if state.measure_packets < MEASURE_MIN_PACKETS then
        finalize(state, "abstain", "insufficient_measurement_packets", now)
        return
    end
    local measure_rate = rate_bytes_per_second(state.measure_bytes, duration_s)
    if duration_s > MEASURE_DECISION_MAX_DURATION_S then
        finalize(state, "abstain", "measurement_window_exceeded", now)
        return
    end
    if duration_s < MEASURE_MIN_DURATION_S
        and not (state.measure_bytes >= MEASURE_FAST_BYTES
            and duration_s >= MEASURE_MIN_HEALTHY_DURATION_S
            and measure_rate >= HEALTHY_MIN_RATE) then
        finalize(state, "abstain", "insufficient_measurement_duration", now)
        return
    end
    if measure_rate >= HEALTHY_MIN_RATE then
        finalize(state, "abstain", "healthy_fast_flow", now)
        return
    end
    if measure_rate > SUSPECT_MAX_RATE then
        finalize(state, "abstain", "not_strongly_slow", now)
        return
    end
    local baseline_count, baseline_median = baseline_summary(state, os.time())
    if baseline_count >= BASELINE_MIN_COUNT
        and baseline_median >= HEALTHY_MIN_RATE
        and baseline_median >= measure_rate * BASELINE_RATIO then
        finalize(state, "suspect", "strong_slow_with_healthy_baseline", now)
        return
    end
    if measure_rate <= DROP_SUSPECT_MAX_RATE
        and state.qual_rate >= DROP_MIN_QUAL_RATE
        and state.qual_rate >= measure_rate * DROP_RATIO then
        finalize(state, "suspect", "sharp_drop_from_fast_qualification", now)
        return
    end
    finalize(state, "abstain", "strong_slow_without_baseline_or_drop", now)
end

local function measurement_complete(state, now)
    if state.phase ~= "measure" or state.measure_start_dt == nil then
        return false
    end
    local duration_s = now - state.measure_start_dt
    return (state.measure_bytes >= MEASURE_FAST_BYTES
            and duration_s >= MEASURE_MIN_HEALTHY_DURATION_S)
        or (duration_s >= MEASURE_MIN_DURATION_S and state.measure_packets >= MEASURE_MIN_PACKETS)
        or duration_s >= MEASURE_MAX_DURATION_S
end

local function account_incoming_seq(state, seq, payload_len)
    if state.in_seq_max_end == nil then
        state.in_seq_max_end = u32add(seq, payload_len)
        return payload_len, 0, 0
    end
    local start_diff = seq_diff(seq, state.in_seq_max_end)
    if start_diff >= 0 then
        state.in_seq_max_end = u32add(seq, payload_len)
        return payload_len, 0, start_diff
    end
    local end_seq = u32add(seq, payload_len)
    local end_diff = seq_diff(end_seq, state.in_seq_max_end)
    if end_diff <= 0 then
        return 0, payload_len, 0
    end
    state.in_seq_max_end = end_seq
    return end_diff, payload_len - end_diff, 0
end

function googlevideo_shadow(ctx, desync)
    local dis = desync and desync.dis
    local track = desync and desync.track
    if not dis or not dis.tcp or not track or not track.lua_state then
        return VERDICT_PASS
    end

    local now, time_source = now_dt(desync)
    local state = track.lua_state.googlevideo_shadow

    if not now then
        if state then
            if not state.decided then
                finalize(
                    state,
                    "abstain",
                    "time_source_changed",
                    state.last_in_data_dt or state.created_dt or 0
                )
            end
        end
        return VERDICT_PASS
    end

    if dis.frag or dis.frag_off then
        if state and not state.decided then
            finalize(state, "abstain", "fragmented_packet", now)
        end
        return VERDICT_PASS
    end

    if not state then
        if hostname_is_known_non_googlevideo(track.hostname) then
            return VERDICT_PASS
        end
        local hostname = normalize_googlevideo_hostname(track.hostname)
        local dst, dst_port = server_endpoint(desync)
        if dst_port and dst_port ~= 443 then
            return VERDICT_PASS
        end
        state = new_state(hostname, dst, dst_port, now, time_source)
        track.lua_state.googlevideo_shadow = state
    else
        if not state.decided and state.time_source and time_source ~= state.time_source then
            finalize(state, "abstain", "time_source_changed", now)
            return VERDICT_PASS
        end
        if not state.hostname then
            if hostname_is_known_non_googlevideo(track.hostname) then
                track.lua_state.googlevideo_shadow = nil
                return VERDICT_PASS
            end
            state.hostname = normalize_googlevideo_hostname(track.hostname)
        end
        if not state.dst or not state.dst_port then
            local dst, dst_port = server_endpoint(desync)
            state.dst = state.dst or dst
            state.dst_port = state.dst_port or dst_port
        end
        if state.dst_port and state.dst_port ~= 443 then
            return VERDICT_PASS
        end
    end

    local payload = dis.payload or ""
    local payload_len = #payload
    local flags = dis.tcp.th_flags or 0

    if state.decided then
        -- Passive shadow: no cutoff, drop, modify, mark or reset. The
        -- monitor simply ignores every further packet of this connection.
        return VERDICT_PASS
    end

    if desync.replay then
        if state.phase == "qualify" or state.phase == "measure" then
            state.replay_packets = state.replay_packets + 1
            finalize(state, "abstain", "replay_or_reasm_contamination", now)
        end
        return VERDICT_PASS
    end

    if state.phase == "qualify" and state.request_proxy_dt ~= nil
        and now - state.request_proxy_dt > QUAL_TOTAL_DEADLINE_S then
        finalize(state, "abstain", "qualification_timeout", now)
        return VERDICT_PASS
    end

    if bitand(flags, TH_RST) ~= 0 then
        finalize(state, "abstain", "connection_reset_before_decision", now)
        return VERDICT_PASS
    end

    if bitand(flags, TH_FIN) ~= 0 and payload_len == 0 then
        if state.last_in_data_dt ~= nil then
            local tail_gap_s = now - state.last_in_data_dt
            if tail_gap_s < 0 then
                finalize(state, "abstain", "time_regression", now)
                return VERDICT_PASS
            end
            -- An empty FIN must not dilute the measured rate with an
            -- uncounted final pause: account it exactly like a gap before
            -- another data packet and also expose it as tail_gap_ms.
            state.tail_gap_s = tail_gap_s
            record_gap(state, tail_gap_s)
        end
        if measurement_complete(state, now) then
            evaluate_measurement(state, now)
        else
            finalize(state, "abstain", "flow_ended_before_measurement", now)
        end
        return VERDICT_PASS
    end

    if desync.outgoing then
        if is_client_hello(desync, payload) then
            state.client_hello_seen = true
            return VERDICT_PASS
        end
        if payload_len == 0 then
            if state.phase == "measure" and dis.tcp.th_win == 0 then
                state.zero_window_acks = state.zero_window_acks + 1
                finalize(state, "abstain", "receiver_window_closed", now)
            end
            return VERDICT_PASS
        end
        if not state.server_hello_seen then
            return VERDICT_PASS
        end
        local app_data = is_tls_app_data(payload)
            or (state.outgoing_app_started and tls_record_type(payload) ~= 0x16)
        if not app_data then
            return VERDICT_PASS
        end
        state.outgoing_app_started = true

        if not state.request_proxy_seen then
            state.outgoing_app_bytes = state.outgoing_app_bytes + payload_len
            state.outgoing_app_packets = state.outgoing_app_packets + 1
            if payload_len > state.outgoing_app_max_packet then
                state.outgoing_app_max_packet = payload_len
            end
            if state.outgoing_app_packets == 1
                and payload_len >= 16 and payload_len <= 160 then
                state.finished_proxy_seen = true
            end
            local proxy = payload_len >= REQUEST_PROXY_MIN_TOTAL
                or (state.finished_proxy_seen
                    and state.outgoing_app_packets >= 2
                    and payload_len >= REQUEST_PROXY_MIN_PACKET)
                or (state.outgoing_app_bytes >= REQUEST_PROXY_MIN_TOTAL
                    and state.outgoing_app_packets >= 2
                    and state.outgoing_app_max_packet >= REQUEST_PROXY_MIN_PACKET)
            if proxy then
                if not state.hostname or not state.dst or state.dst_port ~= 443 then
                    finalize(state, "abstain", "hostname_or_dst_unknown", now)
                        else
                    state.request_proxy_seen = true
                    state.request_proxy_dt = now
                    state.phase = "qualify"
                    state.last_in_data_dt = nil
                end
            end
            return VERDICT_PASS
        end

        state.outgoing_app_bytes_after_proxy =
            state.outgoing_app_bytes_after_proxy + payload_len
        if payload_len >= NEW_REQUEST_BURST_BYTES
            and state.incoming_data_packets_total > 0
            and (state.phase == "qualify" or state.phase == "measure") then
            state.outgoing_new_request_bursts = state.outgoing_new_request_bursts + 1
            finalize(state, "abstain", "multiple_request_bursts", now)
        end
        return VERDICT_PASS
    end

    -- Incoming direction.
    if not state.server_hello_seen then
        if is_server_hello(desync, payload) then
            state.server_hello_seen = true
            state.server_hello_dt = now
            state.phase = "await_request"
            return VERDICT_PASS
        end
        if payload_len > 0 then
            state.pre_server_hello_in_bytes =
                state.pre_server_hello_in_bytes + payload_len
            if state.pre_server_hello_in_bytes > PRE_REQUEST_MAX_BYTES then
                finalize(state, "abstain", "server_hello_not_observed", now)
                end
        end
        return VERDICT_PASS
    end

    if payload_len == 0 then
        return VERDICT_PASS
    end
    if is_server_hello(desync, payload) then
        return VERDICT_PASS
    end

    local new_bytes, retrans_bytes, gap_bytes =
        account_incoming_seq(state, dis.tcp.th_seq, payload_len)

    if new_bytes == 0 then
        if state.request_proxy_seen then
            state.retrans_packets = state.retrans_packets + 1
            state.retrans_bytes = state.retrans_bytes + retrans_bytes
            local contaminated = contamination_reason(state)
            if contaminated == "retransmission_contamination" then
                finalize(state, "abstain", contaminated, now)
            end
        end
        return VERDICT_PASS
    end

    if gap_bytes > 0 and state.request_proxy_seen then
        state.seq_gap_events = state.seq_gap_events + 1
        state.seq_gap_bytes = state.seq_gap_bytes + gap_bytes
        finalize(state, "abstain", "seq_gap_or_out_of_order", now)
        return VERDICT_PASS
    end

    if not state.request_proxy_seen then
        state.pre_request_in_bytes = state.pre_request_in_bytes + new_bytes
        state.pre_request_in_packets = state.pre_request_in_packets + 1
        if state.pre_request_in_bytes > PRE_REQUEST_MAX_BYTES
            or state.pre_request_in_packets > PRE_REQUEST_MAX_PACKETS then
            finalize(state, "abstain", "request_proxy_missing_after_incoming_data", now)
        end
        return VERDICT_PASS
    end

    if state.last_in_data_dt ~= nil then
        local gap_s = now - state.last_in_data_dt
        if gap_s < 0 then
            finalize(state, "abstain", "time_regression", now)
            return VERDICT_PASS
        end
        record_gap(state, gap_s)
        if gap_s > MAX_GAP_S then
            if state.phase == "qualify"
                and state.qual_bytes < SMALL_CANDIDATE_BYTES
                and state.qual_packets < SMALL_CANDIDATE_PACKETS then
                if state.reset_count >= MAX_QUAL_RESETS then
                    state.reset_count = state.reset_count + 1
                    finalize(state, "abstain", "qualification_reset_limit", now)
                    return VERDICT_PASS
                end
                -- Gap counters describe the new candidate; reset_count and
                -- the total deadline from request_proxy_dt are cumulative,
                -- so a small intermittent flow cannot reset forever.
                reset_qualification_candidate(state)
            elseif state.phase == "measure" then
                finalize(state, "abstain", "pause_or_gap_during_measurement", now)
                return VERDICT_PASS
            else
                finalize(state, "abstain", "intermittent_or_pause_before_qualification", now)
                return VERDICT_PASS
            end
        elseif state.gaps_gt_500ms > MAX_GAPS_GT_500MS
            or state.gaps_gt_250ms > MAX_GAPS_GT_250MS then
            finalize(state, "abstain", "intermittent_flow_pauses", now)
            return VERDICT_PASS
        end
    end

    if state.phase == "qualify" and state.qual_start_dt == nil then
        state.qual_start_dt = now
    end
    state.last_in_data_dt = now
    state.incoming_data_bytes_total = state.incoming_data_bytes_total + new_bytes
    state.incoming_data_packets_total = state.incoming_data_packets_total + 1
    if state.incoming_packet_min == nil or new_bytes < state.incoming_packet_min then
        state.incoming_packet_min = new_bytes
    end
    if new_bytes > state.incoming_packet_max then
        state.incoming_packet_max = new_bytes
    end
    if retrans_bytes > 0 then
        state.retrans_bytes = state.retrans_bytes + retrans_bytes
    end

    if state.phase == "qualify" then
        state.qual_bytes = state.qual_bytes + new_bytes
        state.qual_packets = state.qual_packets + 1
        if now - state.qual_start_dt > QUAL_MAX_DURATION_S then
            finalize(state, "abstain", "qualification_timeout", now)
        elseif state.qual_bytes >= QUAL_BYTES and state.qual_packets >= QUAL_PACKETS then
            state.qual_end_dt = now
            state.qual_rate = rate_bytes_per_second(
                state.qual_bytes,
                now - state.qual_start_dt
            )
            state.phase = "measure"
            state.measure_bytes = 0
            state.measure_packets = 0
            state.measure_start_dt = now
            state.last_in_data_dt = now
        end
    elseif state.phase == "measure" then
        state.measure_bytes = state.measure_bytes + new_bytes
        state.measure_packets = state.measure_packets + 1
        if measurement_complete(state, now) then
            evaluate_measurement(state, now)
        end
    end

    if bitand(flags, TH_FIN) ~= 0 and not state.decided then
        if measurement_complete(state, now) then
            evaluate_measurement(state, now)
        else
            finalize(state, "abstain", "flow_ended_before_measurement", now)
        end
    end

    return VERDICT_PASS
end
