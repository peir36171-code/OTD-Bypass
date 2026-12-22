<script lang="ts">
  import {
    MonitorPlay,
    MessageCircle,
    Search,
    Cloud,
    Gamepad2,
    Globe,
    AudioLines,
    Send,
    Shield,
    Layers,
    Radio,
    Tv,
    Video,
  } from "@lucide/svelte";

  let { name, size = 18 }: { name: string; size?: number } = $props();

  const map: Record<string, typeof Globe> = {
    youtube: MonitorPlay,
    discord: MessageCircle,
    google: Search,
    cloudflare: Cloud,
    steam: Gamepad2,
    telegram: Send,
    spotify: AudioLines,
    twitch: Tv,
    video: Video,
    radio: Radio,
    shield: Shield,
    layers: Layers,
  };

  let Icon = $derived(map[name] ?? Globe);
</script>

<Icon {size} />
