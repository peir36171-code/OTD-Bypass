-- otd-general-rotation.lua
--
-- Собственная Lua-ротация desync-цепочек General TCP 80/443 внутри одного
-- профиля. Pinned winws2 v1.0.8 такого режима, синтаксиса кандидатов,
-- cooldown, sticky success и журнала переключений не предоставляет,
-- поэтому вся политика реализована здесь.
--
-- Решение принимается один раз на соединение при первом исходящем
-- tls_client_hello/http_req и не меняется внутри соединения. Ротация
-- действует только на новые соединения: она не воскрешает уже разорванное
-- соединение и не чинит активный голосовой UDP (UDP здесь не обрабатывается).
--
-- Интеграция генерируется Rust-модулем general_rotation:
--   --lua-init=@{LUA}otd-general-rotation.lua  (после zapret-antidpi.lua)
--   в General-профиле вместо исходной цепочки:
--   --lua-desync=otd_general_rotation:cooldown=120:cooldown_max=1800:sticky_ttl=1800:key_ttl=3600:max_keys=1024:max_candidates=4:fail_threshold=2:fail_window=300:probe_timeout=6:max_rotations=6:rotation_window=600:max_attempts=4096
--   --lua-desync=otd_rotation_candidate:idx=1:id=<preset-id>:mech=<mechanism>
--   <desync-цепочка кандидата 1>
--   --lua-desync=otd_rotation_candidate:idx=2:id=<preset-id>:mech=<mechanism>
--   <desync-цепочка кандидата 2>
--   ... всего не более четырёх кандидатов ...
--
-- Задуманная схема: оркестратор вызывает orchestrate() из zapret-lib.lua,
-- режет захваченный execution plan по маркерам otd_rotation_candidate и
-- пытается выполнить только цепочку выбранного кандидата через
-- plan_instance_execute(). Маркеры сами по себе ничего не делают; без
-- оркестратора перед ними профиль собирать нельзя.
--
-- Непроверенные runtime-факты pinned winws2 v1.0.8 (до живого запуска не
-- считать доказанными):
-- - семантика orchestrate/execution_plan/plan_instance_execute и
--   payload-фильтров отдельных instances в захваченном плане;
-- - доступность и момент заполнения track.hostname, сохранение
--   track.lua_state на соединение, стабильность и уникальность
--   func_instance;
-- - вызов и точность timer_set, значения l7payload входящих пакетов,
--   доступность bitand/TH_* и ntop;
-- - направление и буферизация Lua print и попадание журнала в stdout
--   winws2 и далее в журнал daemon.
--
-- Ключ состояния задуман как hostname из conntrack, если он доступен, либо
-- IP назначения, плюс порт 80/443. SNI-метки для идентификации стратегии
-- не используются. Журнал задуман через print (DLOG только fallback) и по
-- построению содержит только переходы и причины, без payload, hostname и
-- IP: ключ в журнале - короткий хэш.
--   otd_rotation event=rotate key=<hash> port=443 from=<id> to=<id> reason=cooldown
--
-- Успех попытки: только входящий tls_server_hello/http_reply после
-- ClientHello/HTTP-запроса. Исходящие unknown-данные после ClientHello
-- успехом не считаются: без живого доказательства их нельзя надёжно
-- отличить от продолжения или ретрансмита ClientHello, а ложный sticky
-- success недопустим. Исходящее HTTP-тело успехом тоже не считается.
-- Отказ: входящий RST/FIN до успеха либо отсутствие успеха за
-- probe_timeout секунд (таймер).
-- Интеграция задуманно расширяет --payload General-профиля наблюдаемыми
-- типами без unknown; до живого доказательства нельзя утверждать, что
-- оркестратор увидит все нужные пакеты или что цепочка кандидата не
-- выполнится на наблюдаемых пакетах вместо исходящих
-- tls_client_hello/http_req.

local ROOT = _G.OTD_GENERAL_ROTATION or {}
_G.OTD_GENERAL_ROTATION = ROOT
ROOT.states = ROOT.states or {}

local function num(v, def)
    local n = tonumber(v)
    if n and n > 0 then return n end
    return def
end

local function parse_config(arg)
    arg = arg or {}
    local cfg = {
        cooldown = num(arg.cooldown, 120),
        cooldown_max = num(arg.cooldown_max, 1800),
        sticky_ttl = num(arg.sticky_ttl, 1800),
        key_ttl = num(arg.key_ttl, 3600),
        max_keys = math.floor(num(arg.max_keys, 1024)),
        max_candidates = math.max(2, math.min(4, math.floor(num(arg.max_candidates, 4)))),
        fail_threshold = math.floor(num(arg.fail_threshold, 2)),
        fail_window = num(arg.fail_window, 300),
        probe_timeout = num(arg.probe_timeout, 6),
        max_rotations = math.floor(num(arg.max_rotations, 6)),
        rotation_window = num(arg.rotation_window, 600),
        max_attempts = math.floor(num(arg.max_attempts, 4096)),
    }
    if cfg.cooldown_max < cfg.cooldown then cfg.cooldown_max = cfg.cooldown end
    return cfg
end

local function get_state(desync, cfg)
    local id = desync.func_instance or 'otd_general_rotation'
    local st = ROOT.states[id]
    if not st then
        st = { keys = {}, key_count = 0, attempts = {}, attempt_count = 0, seq = 0, probe_seq = 0 }
        ROOT.states[id] = st
    end
    st.cfg = cfg
    return st
end

local function key_hash(s)
    local h = 5381
    for i = 1, #s do
        h = (h * 33 + string.byte(s, i)) % 4294967296
    end
    local hex = '0123456789abcdef'
    local out = ''
    for _ = 1, 8 do
        local d = h % 16
        out = string.sub(hex, d + 1, d + 1) .. out
        h = (h - d) / 16
    end
    return out
end

local function journal(st, event, entry, port, from_id, to_id, reason)
    if event == 'config_error' or event == 'key_limit' then
        local flag = event .. '_logged'
        if st[flag] then return end
        st[flag] = true
    end
    local log = print or DLOG
    if not log then return end
    log('otd_rotation event=' .. event
        .. ' key=' .. (entry and entry.hash or '-')
        .. ' port=' .. tostring(port or '-')
        .. ' from=' .. (from_id or '-')
        .. ' to=' .. (to_id or '-')
        .. ' reason=' .. (reason or '-'))
end

local function evict_keys(st, now)
    for k, e in pairs(st.keys) do
        if e.inflight == 0 and now - e.last_seen > st.cfg.key_ttl then
            st.keys[k] = nil
            st.key_count = st.key_count - 1
        end
    end
    while st.key_count >= st.cfg.max_keys do
        local oldest_k, oldest_t = nil, nil
        for k, e in pairs(st.keys) do
            if e.inflight == 0 and (not oldest_t or e.last_seen < oldest_t) then
                oldest_k, oldest_t = k, e.last_seen
            end
        end
        if not oldest_k then break end
        st.keys[oldest_k] = nil
        st.key_count = st.key_count - 1
    end
end

local function get_entry(st, key, now)
    local e = st.keys[key]
    if e and e.inflight == 0 and now - e.last_seen > st.cfg.key_ttl then
        st.keys[key] = nil
        st.key_count = st.key_count - 1
        e = nil
    end
    if not e then
        if st.key_count >= st.cfg.max_keys then evict_keys(st, now) end
        if st.key_count >= st.cfg.max_keys then return nil end
        e = {
            hash = key_hash(key),
            last_seen = now,
            inflight = 0,
            cand = {},
            rotations = 0,
            rotation_window_start = now,
        }
        st.keys[key] = e
        st.key_count = st.key_count + 1
    end
    e.last_seen = now
    return e
end

local function cand_state(entry, id)
    local c = entry.cand[id]
    if not c then
        c = { failures = 0, fail_window_start = 0, cooldown_until = 0, backoff = 0, probe_inflight = false, probe_until = 0, probe_token = nil }
        entry.cand[id] = c
    end
    return c
end

local function finish_attempt(st, conn)
    if conn.attempt_id and st.attempts[conn.attempt_id] then
        st.attempts[conn.attempt_id] = nil
        st.attempt_count = st.attempt_count - 1
    end
    if conn.counted_inflight and conn.entry and conn.entry.inflight > 0 then
        conn.entry.inflight = conn.entry.inflight - 1
    end
    conn.counted_inflight = false
end

local function live_entry(st, conn)
    if conn.entry and st.keys[conn.key] == conn.entry then
        return conn.entry
    end
    return nil
end

local function record_outcome(st, conn, success, reason)
    if conn.outcome then return end
    conn.outcome = success and 'success' or 'failure'
    local now = os.time()
    local entry = live_entry(st, conn)
    finish_attempt(st, conn)
    if not entry then return end
    entry.last_seen = now
    local c = cand_state(entry, conn.id)
    local was_probe = conn.probe
    if was_probe and c.probe_token ~= conn.probe_token then
        -- Аренда half-open уже передана другой пробе: старый исход не
        -- должен менять cooldown/sticky поверх неё.
        return
    end
    if was_probe then
        c.probe_inflight = false
        c.probe_until = 0
        c.probe_token = nil
    end
    if success then
        if entry.fallback_id == conn.id then
            entry.fallback_id = nil
            entry.fallback_until = 0
        end
        c.failures = 0
        c.fail_window_start = 0
        c.cooldown_until = 0
        c.backoff = 0
        local changed = entry.sticky_id ~= conn.id
        entry.sticky_id = conn.id
        entry.sticky_until = now + st.cfg.sticky_ttl
        if was_probe then
            journal(st, 'half_open_success', entry, conn.port, nil, conn.id, reason)
        elseif changed then
            journal(st, 'sticky_set', entry, conn.port, nil, conn.id, reason)
        end
    else
        if conn.forced and not was_probe then
            -- Вынужденный fallback в all-cooldown не продлевает cooldown:
            -- иначе постоянный трафик навсегда откладывал бы half-open.
            return
        end
        if c.fail_window_start == 0 or now - c.fail_window_start > st.cfg.fail_window then
            c.fail_window_start = now
            c.failures = 0
        end
        c.failures = c.failures + 1
        if was_probe or c.failures >= st.cfg.fail_threshold then
            local cd = st.cfg.cooldown * (2 ^ math.min(c.backoff, 10))
            if cd > st.cfg.cooldown_max then cd = st.cfg.cooldown_max end
            c.backoff = c.backoff + 1
            c.cooldown_until = now + cd
            c.failures = 0
            c.fail_window_start = 0
            if entry.sticky_id == conn.id then
                entry.sticky_id = nil
                entry.sticky_until = 0
            end
            journal(st, was_probe and 'half_open_failure' or 'cooldown_start',
                entry, conn.port, conn.id, nil, reason)
        end
    end
end

local function abandon(st, conn)
    if conn.outcome then return end
    conn.outcome = 'abandoned'
    local entry = live_entry(st, conn)
    finish_attempt(st, conn)
    if entry and conn.probe then
        local c = cand_state(entry, conn.id)
        if c.probe_token == conn.probe_token then
            c.probe_inflight = false
            c.probe_until = 0
            c.probe_token = nil
        end
    end
end

local function select_candidate(st, entry, candidates)
    local now = os.time()
    if entry.fallback_id and entry.fallback_until and now < entry.fallback_until then
        local fallback_idx = nil
        local other_available = false
        for i, cand in ipairs(candidates) do
            local c = cand_state(entry, cand.id)
            local probe_busy = c.probe_inflight and now < (c.probe_until or 0)
            local available = c.cooldown_until <= now and not probe_busy
            if cand.id == entry.fallback_id then
                fallback_idx = i
            elseif available then
                other_available = true
            end
        end
        if fallback_idx and not other_available then
            return fallback_idx, false, 'fallback_pin'
        end
    end
    entry.fallback_id = nil
    entry.fallback_until = 0
    local order, seen, by_id = {}, {}, {}
    for i, cand in ipairs(candidates) do by_id[cand.id] = i end
    local function push(id)
        if id and by_id[id] and not seen[id] then
            seen[id] = true
            order[#order + 1] = id
        end
    end
    if entry.sticky_id and entry.sticky_until and now < entry.sticky_until then
        push(entry.sticky_id)
    end
    for _, cand in ipairs(candidates) do push(cand.id) end
    for _, id in ipairs(order) do
        local c = cand_state(entry, id)
        if c.cooldown_until > now then
            -- кандидат в cooldown: пропускаем
        elseif c.backoff > 0 and c.cooldown_until > 0 then
            -- cooldown истёк, успех ещё не подтверждён: half-open проба,
            -- только одна одновременно на ключ и кандидата
            if not c.probe_inflight or now >= (c.probe_until or 0) then
                return by_id[id], true, 'half_open'
            end
        else
            local reason = 'order'
            if entry.sticky_id == id and entry.sticky_until and now < entry.sticky_until then
                reason = 'sticky'
            end
            return by_id[id], false, reason
        end
    end
    -- Все кандидаты в cooldown или half-open проба уже идёт: не крутимся
    -- по кругу на каждом соединении, а пинимся к кандидату с самым ранним
    -- истечением cooldown до этого момента.
    local best_idx, best_until = nil, nil
    for pass = 1, 2 do
        for i, cand in ipairs(candidates) do
            local c = cand_state(entry, cand.id)
            local probe_busy = c.probe_inflight and now < (c.probe_until or 0)
            if pass == 2 or not probe_busy then
                local until_t = c.cooldown_until > now and c.cooldown_until
                    or (probe_busy and c.probe_until or now + st.cfg.probe_timeout)
                if not best_until or until_t < best_until then
                    best_idx, best_until = i, until_t
                end
            end
        end
        if best_idx then break end
    end
    entry.fallback_id = candidates[best_idx].id
    entry.fallback_until = best_until
    return best_idx, false, 'all_cooldown'
end

local function note_selection(st, entry, candidates, idx, probe, reason, port)
    local id = candidates[idx].id
    local now = os.time()
    if entry.current_id and entry.current_id ~= id then
        if now - entry.rotation_window_start > st.cfg.rotation_window then
            entry.rotation_window_start = now
            entry.rotations = 0
            entry.budget_logged = false
        end
        local prev = cand_state(entry, entry.current_id)
        local forced = probe or reason == 'all_cooldown' or reason == 'fallback_pin'
            or prev.cooldown_until > now
        if not forced and entry.rotations >= st.cfg.max_rotations then
            if not entry.budget_logged then
                entry.budget_logged = true
                journal(st, 'rotation_budget_exhausted', entry, port, entry.current_id, id, 'budget')
            end
            for i, cand in ipairs(candidates) do
                if cand.id == entry.current_id then
                    return i, false, 'budget_pin'
                end
            end
        end
        entry.rotations = entry.rotations + 1
        journal(st, 'rotate', entry, port, entry.current_id, id, reason)
    elseif probe then
        journal(st, 'half_open_probe', entry, port, entry.current_id, id, 'half_open')
    elseif reason == 'all_cooldown' then
        journal(st, 'fallback_all_cooldown', entry, port, entry.current_id, id, 'all_cooldown')
    end
    entry.current_id = id
    return idx, probe, reason
end

local function parse_plan(desync, cfg)
    local candidates, current, seen = {}, nil, {}
    for _, inst in ipairs(desync.plan or {}) do
        if inst.func == 'otd_rotation_candidate' then
            local id = inst.arg and inst.arg.id
            local idx = tonumber(inst.arg and inst.arg.idx)
            if not id or id == '' or seen[id] or idx ~= #candidates + 1 then
                return nil
            end
            seen[id] = true
            current = { id = id, instances = {} }
            candidates[#candidates + 1] = current
        elseif current then
            current.instances[#current.instances + 1] = inst
        else
            return nil
        end
    end
    if #candidates == 0 then return nil end
    for _, cand in ipairs(candidates) do
        if #cand.instances == 0 then return nil end
    end
    if #candidates > cfg.max_candidates then return nil end
    return candidates
end

local function execute_candidate(desync, cand)
    local verdict = VERDICT_PASS
    for _, inst in ipairs(cand.instances) do
        verdict = plan_instance_execute(desync, verdict, inst)
    end
    return verdict
end

local function connection_key(desync, port)
    local host = desync.track and desync.track.hostname
    if type(host) == 'string' and host ~= '' then
        host = string.lower(host)
        host = string.gsub(host, '%.$', '')
        return 'h:' .. host .. '|' .. port
    end
    local dis = desync.dis
    local dst = dis.ip and dis.ip.ip_dst or dis.ip6 and dis.ip6.ip6_dst
    if dst and ntop then
        local ok, text = pcall(ntop, dst)
        if ok and type(text) == 'string' and text ~= '' then
            return 'i:' .. text .. '|' .. port
        end
    end
    return nil
end

function otd_general_rotation_timeout(name, data)
    if not data then return end
    local st = ROOT.states[data.state_id]
    if not st then return end
    local conn = st.attempts[data.attempt_id]
    if not conn or conn.outcome then return end
    record_outcome(st, conn, false, 'timeout')
end

local function execute_first_chain(desync)
    local in_first, executed = false, false
    local verdict = VERDICT_PASS
    for _, inst in ipairs(desync.plan or {}) do
        if inst.func == 'otd_rotation_candidate' then
            if in_first then break end
            in_first = true
        elseif in_first then
            verdict = plan_instance_execute(desync, verdict, inst)
            executed = true
        end
    end
    if executed then return verdict end
    return nil
end

function otd_rotation_candidate(ctx, desync)
    -- Маркер границы цепочки кандидата. При корректной сборке его всегда
    -- перехватывает оркестратор выше по профилю и сюда управление не попадает.
    return VERDICT_PASS
end

function otd_general_rotation(ctx, desync)
    local cfg = parse_config(desync.arg)
    local st = get_state(desync, cfg)
    local dis = desync.dis
    -- Захватываем и отменяем остаток execution plan на каждом пакете:
    -- иначе после возврата оркестратора winws2 выполнил бы маркеры и все
    -- цепочки кандидатов подряд.
    if ctx then orchestrate(ctx, desync) end
    if not dis or not dis.tcp then return VERDICT_PASS end
    local tcp = dis.tcp
    local port = desync.outgoing and tcp.th_dport or tcp.th_sport
    if port ~= 80 and port ~= 443 then return VERDICT_PASS end
    local is_start = desync.outgoing
        and (desync.l7payload == 'tls_client_hello' or desync.l7payload == 'http_req')
        and #(dis.payload or '') > 0
    if not desync.track or not desync.track.lua_state then
        -- Без conntrack честной ротации нет: только базовая цепочка.
        if not is_start then return VERDICT_PASS end
        local candidates = parse_plan(desync, cfg)
        if candidates then
            return execute_candidate(desync, candidates[1])
        end
        journal(st, 'config_error', nil, port, nil, nil, 'no_track_or_plan')
        local verdict = execute_first_chain(desync)
        if verdict ~= nil then return verdict end
        return VERDICT_PASS
    end
    local conn = desync.track.lua_state.otd_general_rotation
    if conn and conn.dead then
        -- Не cutoff: оркестратор обязан продолжать захватывать plan, иначе
        -- цепочки кандидатов начнут выполняться напрямую.
        return VERDICT_PASS
    end
    if not desync.outgoing then
        if not conn or conn.outcome then return VERDICT_PASS end
        if bitand(tcp.th_flags, TH_RST) ~= 0 then
            record_outcome(st, conn, false, 'rst')
            conn.dead = true
        elseif desync.l7payload == 'tls_server_hello' or desync.l7payload == 'http_reply' then
            record_outcome(st, conn, true, 'response')
        elseif bitand(tcp.th_flags, TH_FIN) ~= 0 then
            record_outcome(st, conn, false, 'fin')
            conn.dead = true
        end
        return VERDICT_PASS
    end
    if bitand(tcp.th_flags, TH_RST + TH_FIN) ~= 0 and #(dis.payload or '') == 0 then
        if conn then
            abandon(st, conn)
            conn.dead = true
        end
        return VERDICT_PASS
    end
    if not is_start then return VERDICT_PASS end
    local candidates = parse_plan(desync, cfg)
    if not candidates then
        journal(st, 'config_error', nil, port, nil, nil, 'bad_plan')
        if not conn then
            local verdict = execute_first_chain(desync)
            if verdict ~= nil then return verdict end
        end
        return VERDICT_PASS
    end
    if not conn then
        local key = connection_key(desync, port)
        if not key then
            return execute_candidate(desync, candidates[1])
        end
        local now = os.time()
        local entry = get_entry(st, key, now)
        if not entry then
            journal(st, 'key_limit', nil, port, nil, candidates[1].id, 'key_limit')
            return execute_candidate(desync, candidates[1])
        end
        local idx, probe, reason = select_candidate(st, entry, candidates)
        idx, probe, reason = note_selection(st, entry, candidates, idx, probe, reason, port)
        conn = {
            key = key,
            entry = entry,
            counted_inflight = false,
            port = port,
            idx = idx,
            id = candidates[idx].id,
            probe = probe,
            protocol = desync.l7payload,
            forced = reason == 'all_cooldown' or reason == 'fallback_pin',
            started_at = now,
        }
        desync.track.lua_state.otd_general_rotation = conn
        if probe then
            local pc = cand_state(entry, conn.id)
            st.probe_seq = (st.probe_seq or 0) + 1
            conn.probe_token = st.probe_seq
            pc.probe_token = conn.probe_token
            pc.probe_inflight = true
            pc.probe_until = now + cfg.probe_timeout + 2
        end
        if st.attempt_count < cfg.max_attempts then
            entry.inflight = entry.inflight + 1
            conn.counted_inflight = true
            st.seq = st.seq + 1
            conn.attempt_id = st.seq
            conn.state_id = desync.func_instance or 'otd_general_rotation'
            st.attempts[conn.attempt_id] = conn
            st.attempt_count = st.attempt_count + 1
            timer_set('otd_rot_' .. key_hash(conn.state_id) .. '_' .. conn.attempt_id, 'otd_general_rotation_timeout',
                cfg.probe_timeout * 1000, true,
                { state_id = conn.state_id, attempt_id = conn.attempt_id })
        end
    end
    for _, cand in ipairs(candidates) do
        if cand.id == conn.id then
            return execute_candidate(desync, cand)
        end
    end
    journal(st, 'config_error', nil, port, nil, conn.id, 'candidate_missing')
    return VERDICT_PASS
end
