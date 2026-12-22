//! Чистый builder «Адаптивного микса».
//!
//! Модуль не выполняет IO: на вход получает пресеты из манифеста, выбор групп,
//! домены для генерируемых списков и опции, а на выход возвращает готовые
//! аргументы `winws2`, provenance профилей, генерируемые файлы и предупреждения.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha2::{Digest, Sha256};
use shared::manifest::StrategyPreset;

const BASE_LUA: [&str; 3] = [
    "--lua-init=@{LUA}blobs.lua",
    "--lua-init=@{LUA}zapret-lib.lua",
    "--lua-init=@{LUA}zapret-antidpi.lua",
];
const DISCORD_FILE: &str = "otd-mix-discord.txt";
const IPSET_EXCLUDE_FILE: &str = "otd-mix-ipset-exclude.txt";
const MAX_ARGS_LEN: usize = 30_000;
const MEDIA_PORTS: [(u16, u16); 5] = [
    (2053, 2053),
    (2083, 2083),
    (2087, 2087),
    (2096, 2096),
    (8443, 8443),
];
const DISCORD_UDP_PORTS: [(u16, u16); 2] = [(19294, 19344), (50000, 50100)];

/// Группа сервиса, для которой выбирается пресет.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MixGroup {
    YoutubeGoogle,
    Discord,
    General,
}

impl fmt::Display for MixGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::YoutubeGoogle => write!(f, "YouTube/Google"),
            Self::Discord => write!(f, "Discord"),
            Self::General => write!(f, "General"),
        }
    }
}

/// Идентификаторы пресетов для трёх групп.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MixSelection {
    pub youtube_google: String,
    pub discord: String,
    pub general: String,
}

/// Домены для генерируемых списков builder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MixDomains {
    pub discord: Vec<String>,
    pub ipset_exclude: Vec<String>,
}

/// Опции построения микса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixOptions {
    pub scoped_clones: bool,
    pub allow_alt5_scoped_clone: bool,
}

impl Default for MixOptions {
    fn default() -> Self {
        Self {
            scoped_clones: true,
            allow_alt5_scoped_clone: false,
        }
    }
}

/// Роль профиля в пресете или в собранном миксе.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProfileRole {
    QuicGeneral,
    DiscordUdp,
    DiscordMediaTcp,
    GoogleVideoTcp,
    GoogleTcp,
    GeneralTcp,
    CombinedTcp,
    IpsetQuic,
    IpsetTcp,
    DiscordQuicClone,
    YoutubeQuicClone,
    DiscordTcpClone,
}

impl ProfileRole {
    fn rank(self) -> usize {
        match self {
            Self::DiscordUdp => 0,
            Self::DiscordQuicClone => 1,
            Self::YoutubeQuicClone => 2,
            Self::DiscordMediaTcp => 3,
            Self::DiscordTcpClone => 4,
            Self::GoogleVideoTcp => 5,
            Self::GoogleTcp => 6,
            Self::QuicGeneral => 7,
            Self::GeneralTcp | Self::CombinedTcp => 8,
            Self::IpsetQuic => 9,
            Self::IpsetTcp => 10,
        }
    }

    fn is_udp(self) -> bool {
        matches!(
            self,
            Self::QuicGeneral
                | Self::DiscordUdp
                | Self::IpsetQuic
                | Self::DiscordQuicClone
                | Self::YoutubeQuicClone
        )
    }

    fn natural_group(self) -> MixGroup {
        match self {
            Self::DiscordUdp
            | Self::DiscordMediaTcp
            | Self::DiscordQuicClone
            | Self::DiscordTcpClone => MixGroup::Discord,
            Self::GoogleVideoTcp | Self::GoogleTcp | Self::YoutubeQuicClone => {
                MixGroup::YoutubeGoogle
            }
            Self::QuicGeneral
            | Self::GeneralTcp
            | Self::CombinedTcp
            | Self::IpsetQuic
            | Self::IpsetTcp => MixGroup::General,
        }
    }
}

impl fmt::Display for ProfileRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Происхождение одного профиля в результате.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileProvenance {
    pub role: ProfileRole,
    pub group: MixGroup,
    pub source_preset: String,
    pub synthesized: bool,
    pub udp: bool,
}

/// Файл, который вызывающий код должен записать рядом со списками.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedFile {
    pub file_name: String,
    pub contents: String,
}

/// Результат построения микса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltMix {
    pub args: Vec<String>,
    pub profiles: Vec<ProfileProvenance>,
    pub generated_files: Vec<GeneratedFile>,
    pub warnings: Vec<String>,
    pub mix_key: String,
}

impl BuiltMix {
    /// Удаляет UDP-профили по provenance и `--wf-udp-out`.
    pub fn without_udp(&self) -> Result<Self, MixError> {
        let segments = split_segments(&self.args);
        let mut kept_segments: Vec<Vec<String>> = Vec::new();
        let mut kept_profiles: Vec<ProfileProvenance> = Vec::new();
        let mut profile_index = 0usize;

        for segment in segments {
            if segment.is_empty() {
                continue;
            }
            if is_template_or_global_segment(&segment) {
                kept_segments.push(
                    segment
                        .into_iter()
                        .filter(|arg| !arg.starts_with("--wf-udp-out="))
                        .collect(),
                );
            } else {
                let provenance =
                    self.profiles
                        .get(profile_index)
                        .ok_or_else(|| MixError::Validation {
                            detail: "profile segment count does not match provenance".to_string(),
                        })?;
                profile_index += 1;
                if !provenance.udp {
                    kept_segments.push(segment);
                    kept_profiles.push(provenance.clone());
                }
            }
        }

        if profile_index != self.profiles.len() {
            return Err(MixError::Validation {
                detail: "profile segment count does not match provenance".to_string(),
            });
        }
        if kept_profiles.is_empty() {
            return Err(MixError::NoTcpProfiles);
        }

        let mut args: Vec<String> = Vec::new();
        for (index, segment) in kept_segments.into_iter().enumerate() {
            if index > 0 {
                args.push("--new".to_string());
            }
            args.extend(segment);
        }
        validate_built(&args, &kept_profiles, false, false)?;
        let generated_files = self
            .generated_files
            .iter()
            .filter(|file| args.iter().any(|arg| arg.contains(&file.file_name)))
            .cloned()
            .collect();
        let mix_key =
            hash_hex(format!("{}|without-udp|{}", self.mix_key, args.join("\0")).as_bytes());
        Ok(Self {
            args,
            profiles: kept_profiles,
            generated_files,
            warnings: self.warnings.clone(),
            mix_key,
        })
    }
}

/// Классифицированный профиль исходного пресета.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedProfile {
    pub role: ProfileRole,
    pub args: Vec<String>,
    pub udp: bool,
}

/// Явное определение `--blob=name:value` в пресете.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobDefinition {
    pub name: String,
    pub value: String,
}

/// Пресет после классификации профилей и глобальных аргументов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedPreset {
    pub id: String,
    pub profiles: Vec<ClassifiedProfile>,
    pub blobs: Vec<BlobDefinition>,
    pub lua_extras: Vec<String>,
    pub ipcache_args: Vec<String>,
}

impl ClassifiedPreset {
    fn profile(&self, role: ProfileRole) -> Option<&ClassifiedProfile> {
        self.profiles.iter().find(|profile| profile.role == role)
    }

    fn has_role(&self, role: ProfileRole) -> bool {
        self.profile(role).is_some()
    }
}

/// Ошибка построения микса.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MixError {
    #[error("preset {preset} not found for group {group}")]
    PresetNotFound { group: MixGroup, preset: String },
    #[error("duplicate preset id {preset} in manifest")]
    DuplicatePreset { preset: String },
    #[error("unknown profile in preset {preset}: {profile}")]
    UnknownProfile { preset: String, profile: String },
    #[error("duplicate role {role} in preset {preset}")]
    DuplicateRole { preset: String, role: ProfileRole },
    #[error("unknown global argument {arg} in preset {preset}")]
    UnknownGlobal { preset: String, arg: String },
    #[error("template conflict in preset {preset}: {detail}")]
    TemplateConflict { preset: String, detail: String },
    #[error("missing profile {role} for group {group} in preset {preset}")]
    MissingProfile {
        group: MixGroup,
        preset: String,
        role: ProfileRole,
    },
    #[error("missing domains for group {group}")]
    MissingDomains { group: MixGroup },
    #[error("invalid domain {domain}: {reason}")]
    InvalidDomain { domain: String, reason: String },
    #[error("blob conflict for {name}: {detail}")]
    BlobConflict { name: String, detail: String },
    #[error("invalid preset {preset}: {detail}")]
    InvalidPreset { preset: String, detail: String },
    #[error("validation failed: {detail}")]
    Validation { detail: String },
    #[error("no TCP profiles remain after removing UDP")]
    NoTcpProfiles,
    #[error("args length {len} exceeds safe limit {limit}")]
    ArgsTooLong { len: usize, limit: usize },
}

#[derive(Default)]
struct GlobalAcc {
    wf_tcp: Option<String>,
    wf_udp: Option<String>,
    blobs: Vec<BlobDefinition>,
    lua_inits: Vec<String>,
    ipcache_args: Vec<String>,
}

#[derive(Clone)]
struct SelectedProfile {
    provenance: ProfileProvenance,
    args: Vec<String>,
}

/// Классифицирует профили пресета по сигнатуре, а не по позиции.
pub fn classify_preset(preset: &StrategyPreset) -> Result<ClassifiedPreset, MixError> {
    for arg in &preset.args {
        if arg.is_empty() {
            return Err(MixError::InvalidPreset {
                preset: preset.id.clone(),
                detail: "empty argument".to_string(),
            });
        }
        validate_placeholders(arg)?;
    }

    let segments = split_segments(&preset.args);
    let mut globals = GlobalAcc::default();
    let mut profiles: Vec<ClassifiedProfile> = Vec::new();
    let mut template_i_count = 0usize;
    let mut template_h_count = 0usize;

    for (index, segment) in segments.iter().enumerate() {
        if segment.is_empty() {
            if index + 1 == segments.len() {
                continue;
            }
            return Err(MixError::InvalidPreset {
                preset: preset.id.clone(),
                detail: "empty profile segment".to_string(),
            });
        }

        let has_template_i = segment.iter().any(|arg| arg == "--template=i");
        let has_template_h = segment.iter().any(|arg| arg == "--template=h");
        let has_other_template = segment.iter().any(|arg| {
            arg.starts_with("--template=") && arg != "--template=i" && arg != "--template=h"
        });
        if has_other_template || (has_template_i && has_template_h) {
            return Err(MixError::TemplateConflict {
                preset: preset.id.clone(),
                detail: "unknown or combined template definition".to_string(),
            });
        }

        if has_template_i {
            template_i_count += 1;
            let mut excludes: Vec<String> = Vec::new();
            for arg in segment {
                match arg.as_str() {
                    "--template=i" => {}
                    "--ipset-exclude={LISTS}ipset-exclude.txt"
                    | "--ipset-exclude={LISTS}ipset-exclude-user.txt" => excludes.push(arg.clone()),
                    _ if is_global_arg(arg) => process_global_arg(&preset.id, arg, &mut globals)?,
                    _ => {
                        return Err(MixError::UnknownGlobal {
                            preset: preset.id.clone(),
                            arg: arg.clone(),
                        });
                    }
                }
            }
            let expected: BTreeSet<&str> = [
                "--ipset-exclude={LISTS}ipset-exclude.txt",
                "--ipset-exclude={LISTS}ipset-exclude-user.txt",
            ]
            .into_iter()
            .collect();
            let actual: BTreeSet<&str> = excludes.iter().map(String::as_str).collect();
            if excludes.len() != 2 || actual != expected {
                return Err(MixError::TemplateConflict {
                    preset: preset.id.clone(),
                    detail: "template i must contain ipset-exclude and ipset-exclude-user"
                        .to_string(),
                });
            }
        } else if has_template_h {
            template_h_count += 1;
            let mut excludes: Vec<String> = Vec::new();
            let mut imports_i = 0usize;
            for arg in segment {
                match arg.as_str() {
                    "--template=h" => {}
                    "--hostlist-exclude={LISTS}list-exclude.txt"
                    | "--hostlist-exclude={LISTS}list-exclude-user.txt" => {
                        excludes.push(arg.clone())
                    }
                    "--import=i" => imports_i += 1,
                    _ => {
                        return Err(MixError::TemplateConflict {
                            preset: preset.id.clone(),
                            detail: format!("unexpected argument in template h: {arg}"),
                        });
                    }
                }
            }
            let expected: BTreeSet<&str> = [
                "--hostlist-exclude={LISTS}list-exclude.txt",
                "--hostlist-exclude={LISTS}list-exclude-user.txt",
            ]
            .into_iter()
            .collect();
            let actual: BTreeSet<&str> = excludes.iter().map(String::as_str).collect();
            if excludes.len() != 2 || actual != expected || imports_i > 1 {
                return Err(MixError::TemplateConflict {
                    preset: preset.id.clone(),
                    detail: "template h must contain list-exclude, list-exclude-user and optional import i".to_string(),
                });
            }
        } else if segment.iter().all(|arg| is_global_arg(arg)) {
            for arg in segment {
                process_global_arg(&preset.id, arg, &mut globals)?;
            }
        } else {
            profiles.push(classify_profile(&preset.id, segment)?);
        }
    }

    if template_i_count != 1 || template_h_count != 1 {
        return Err(MixError::TemplateConflict {
            preset: preset.id.clone(),
            detail: format!(
                "expected one template i and one template h, got {template_i_count}/{template_h_count}"
            ),
        });
    }
    if globals.wf_tcp.is_none() {
        return Err(MixError::InvalidPreset {
            preset: preset.id.clone(),
            detail: "missing --wf-tcp-out".to_string(),
        });
    }
    for base in BASE_LUA {
        if !globals.lua_inits.iter().any(|arg| arg == base) {
            return Err(MixError::InvalidPreset {
                preset: preset.id.clone(),
                detail: format!("missing base lua-init {base}"),
            });
        }
    }
    if profiles.is_empty() {
        return Err(MixError::InvalidPreset {
            preset: preset.id.clone(),
            detail: "no profiles".to_string(),
        });
    }

    let mut seen_roles: BTreeSet<ProfileRole> = BTreeSet::new();
    for profile in &profiles {
        if !seen_roles.insert(profile.role) {
            return Err(MixError::DuplicateRole {
                preset: preset.id.clone(),
                role: profile.role,
            });
        }
    }
    if seen_roles.contains(&ProfileRole::GeneralTcp)
        && seen_roles.contains(&ProfileRole::CombinedTcp)
    {
        return Err(MixError::InvalidPreset {
            preset: preset.id.clone(),
            detail: "GeneralTcp and CombinedTcp cannot coexist".to_string(),
        });
    }
    if profiles.iter().any(|profile| profile.udp) && globals.wf_udp.is_none() {
        return Err(MixError::InvalidPreset {
            preset: preset.id.clone(),
            detail: "UDP profiles require --wf-udp-out".to_string(),
        });
    }

    let lua_extras = globals
        .lua_inits
        .into_iter()
        .filter(|arg| !BASE_LUA.contains(&arg.as_str()))
        .collect();
    Ok(ClassifiedPreset {
        id: preset.id.clone(),
        profiles,
        blobs: globals.blobs,
        lua_extras,
        ipcache_args: globals.ipcache_args,
    })
}

/// Собирает адаптивный микс из трёх выбранных пресетов.
pub fn build_mix(
    presets: &[StrategyPreset],
    selection: &MixSelection,
    domains: &MixDomains,
    options: &MixOptions,
) -> Result<BuiltMix, MixError> {
    let discord_domains = normalize_domains(&domains.discord)?;
    let ipset_exclude_domains = normalize_domains(&domains.ipset_exclude)?;

    let mut by_id: BTreeMap<&str, &StrategyPreset> = BTreeMap::new();
    for preset in presets {
        if by_id.insert(preset.id.as_str(), preset).is_some() {
            return Err(MixError::DuplicatePreset {
                preset: preset.id.clone(),
            });
        }
    }
    let lookup = |group: MixGroup, id: &str| -> Result<ClassifiedPreset, MixError> {
        let preset = by_id
            .get(id)
            .copied()
            .ok_or_else(|| MixError::PresetNotFound {
                group,
                preset: id.to_string(),
            })?;
        classify_preset(preset)
    };
    let classified_yt = lookup(MixGroup::YoutubeGoogle, &selection.youtube_google)?;
    let classified_discord = lookup(MixGroup::Discord, &selection.discord)?;
    let classified_general = lookup(MixGroup::General, &selection.general)?;

    if selection.youtube_google == selection.discord && selection.discord == selection.general {
        let preset = by_id
            .get(selection.general.as_str())
            .copied()
            .ok_or_else(|| MixError::PresetNotFound {
                group: MixGroup::General,
                preset: selection.general.clone(),
            })?;
        let profiles: Vec<ProfileProvenance> = classified_general
            .profiles
            .iter()
            .map(|profile| ProfileProvenance {
                role: profile.role,
                group: profile.role.natural_group(),
                source_preset: preset.id.clone(),
                synthesized: false,
                udp: profile.udp,
            })
            .collect();
        validate_built(&preset.args, &profiles, false, true)?;
        return Ok(BuiltMix {
            mix_key: hash_hex(
                format!("identity|{}|{}", preset.id, preset.args.join("\0")).as_bytes(),
            ),
            args: preset.args.clone(),
            profiles,
            generated_files: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut selected: Vec<SelectedProfile> = Vec::new();

    // Discord: UDP + media TCP; ALT5 заменяет media synthesized scoped clone.
    selected.push(require_profile(
        &classified_discord,
        ProfileRole::DiscordUdp,
        MixGroup::Discord,
    )?);
    let discord_alt5_synth = if classified_discord
        .profile(ProfileRole::DiscordMediaTcp)
        .is_none()
        && classified_discord.has_role(ProfileRole::CombinedTcp)
    {
        if !options.allow_alt5_scoped_clone {
            return Err(MixError::MissingProfile {
                group: MixGroup::Discord,
                preset: classified_discord.id.clone(),
                role: ProfileRole::DiscordMediaTcp,
            });
        }
        if discord_domains.is_empty() {
            return Err(MixError::MissingDomains {
                group: MixGroup::Discord,
            });
        }
        selected.push(synthesize_alt5(
            &classified_discord,
            MixGroup::Discord,
            ProfileRole::DiscordTcpClone,
            "443,2053,2083,2087,2096,8443",
            &[format!("--hostlist={{LISTS}}{DISCORD_FILE}")],
        )?);
        warnings.push(
            "ALT5 для Discord: добавлен synthesized scoped profile DiscordTcpClone из CombinedTcp"
                .to_string(),
        );
        true
    } else {
        selected.push(require_profile(
            &classified_discord,
            ProfileRole::DiscordMediaTcp,
            MixGroup::Discord,
        )?);
        false
    };

    // YouTube/Google: googlevideo TCP если есть + Google TCP.
    if let Some(profile) = classified_yt.profile(ProfileRole::GoogleVideoTcp) {
        selected.push(make_selected(
            profile,
            MixGroup::YoutubeGoogle,
            &classified_yt.id,
            false,
        ));
    }
    if classified_yt.profile(ProfileRole::GoogleTcp).is_none()
        && classified_yt.has_role(ProfileRole::CombinedTcp)
    {
        if !options.allow_alt5_scoped_clone {
            return Err(MixError::MissingProfile {
                group: MixGroup::YoutubeGoogle,
                preset: classified_yt.id.clone(),
                role: ProfileRole::GoogleTcp,
            });
        }
        selected.push(synthesize_alt5(
            &classified_yt,
            MixGroup::YoutubeGoogle,
            ProfileRole::GoogleTcp,
            "443",
            &["--hostlist={LISTS}list-google.txt".to_string()],
        )?);
        warnings.push(
            "ALT5 для YouTube/Google: добавлен synthesized scoped profile GoogleTcp из CombinedTcp"
                .to_string(),
        );
    } else {
        selected.push(require_profile(
            &classified_yt,
            ProfileRole::GoogleTcp,
            MixGroup::YoutubeGoogle,
        )?);
    }

    // General: QUIC + General/Combined TCP + ipset QUIC + ipset TCP если есть.
    selected.push(require_profile(
        &classified_general,
        ProfileRole::QuicGeneral,
        MixGroup::General,
    )?);
    if let Some(profile) = classified_general.profile(ProfileRole::GeneralTcp) {
        selected.push(make_selected(
            profile,
            MixGroup::General,
            &classified_general.id,
            false,
        ));
    } else if let Some(profile) = classified_general.profile(ProfileRole::CombinedTcp) {
        selected.push(make_selected(
            profile,
            MixGroup::General,
            &classified_general.id,
            false,
        ));
    } else {
        return Err(MixError::MissingProfile {
            group: MixGroup::General,
            preset: classified_general.id.clone(),
            role: ProfileRole::GeneralTcp,
        });
    }
    selected.push(require_profile(
        &classified_general,
        ProfileRole::IpsetQuic,
        MixGroup::General,
    )?);
    if let Some(profile) = classified_general.profile(ProfileRole::IpsetTcp) {
        selected.push(make_selected(
            profile,
            MixGroup::General,
            &classified_general.id,
            false,
        ));
    } else if classified_general.has_role(ProfileRole::CombinedTcp) {
        warnings.push("ALT5 как General: ipset TCP отсутствует по дизайну пресета".to_string());
    } else {
        warnings.push("General preset не содержит IpsetTcp profile".to_string());
    }

    // Scoped-клоны только сужают selector и не меняют desync.
    if options.scoped_clones {
        if selection.discord != selection.general {
            if discord_domains.is_empty() {
                return Err(MixError::MissingDomains {
                    group: MixGroup::Discord,
                });
            }
            selected.push(clone_profile(
                &classified_discord,
                ProfileRole::QuicGeneral,
                ProfileRole::DiscordQuicClone,
                MixGroup::Discord,
                &[format!("--hostlist={{LISTS}}{DISCORD_FILE}")],
            )?);
            if !discord_alt5_synth {
                selected.push(clone_profile(
                    &classified_discord,
                    ProfileRole::GeneralTcp,
                    ProfileRole::DiscordTcpClone,
                    MixGroup::Discord,
                    &[format!("--hostlist={{LISTS}}{DISCORD_FILE}")],
                )?);
            }
        }
        if selection.youtube_google != selection.general {
            selected.push(clone_profile(
                &classified_yt,
                ProfileRole::QuicGeneral,
                ProfileRole::YoutubeQuicClone,
                MixGroup::YoutubeGoogle,
                &["--hostlist-domains=googlevideo.com".to_string()],
            )?);
        }
    } else {
        if selection.discord != selection.general {
            if discord_alt5_synth {
                warnings.push(
                    "Scoped-клоны выключены: основной Discord QUIC обслуживает General".to_string(),
                );
            } else {
                warnings.push(
                    "Scoped-клоны выключены: основной Discord TCP/QUIC обслуживает General"
                        .to_string(),
                );
            }
        }
        if selection.youtube_google != selection.general {
            warnings
                .push("Scoped-клоны выключены: googlevideo QUIC обслуживает General".to_string());
        }
    }

    if !ipset_exclude_domains.is_empty() {
        for profile in &mut selected {
            if matches!(
                profile.provenance.role,
                ProfileRole::IpsetQuic | ProfileRole::IpsetTcp
            ) {
                insert_ipset_exclude(&mut profile.args);
            }
        }
    }

    let mut contributing: Vec<&ClassifiedPreset> = Vec::new();
    for classified in [&classified_yt, &classified_discord, &classified_general] {
        if !contributing.iter().any(|item| item.id == classified.id) {
            contributing.push(classified);
        }
    }
    let blob_args = process_blobs(&mut selected, &contributing)?;

    selected.sort_by_key(|profile| profile.provenance.role.rank());
    let profiles: Vec<ProfileProvenance> = selected
        .iter()
        .map(|profile| profile.provenance.clone())
        .collect();

    let (wf_tcp, wf_udp) = wf_union(&selected)?;
    let lua_extras: BTreeSet<String> = contributing
        .iter()
        .flat_map(|classified| classified.lua_extras.iter().cloned())
        .collect();
    let ipcache_args: Vec<String> = if classified_general.has_role(ProfileRole::CombinedTcp) {
        let args: BTreeSet<String> = classified_general.ipcache_args.iter().cloned().collect();
        if !args.is_empty() {
            warnings.push("--ipcache-* ALT5 включён глобально для всего микса".to_string());
        }
        args.into_iter().collect()
    } else {
        Vec::new()
    };

    let mut args: Vec<String> = Vec::new();
    args.push(format!("--wf-tcp-out={wf_tcp}"));
    if let Some(wf_udp) = wf_udp {
        args.push(format!("--wf-udp-out={wf_udp}"));
    }
    args.extend(blob_args);
    args.extend(BASE_LUA.iter().map(|arg| arg.to_string()));
    args.extend(lua_extras);
    args.extend(ipcache_args);
    args.extend([
        "--template=i".to_string(),
        "--ipset-exclude={LISTS}ipset-exclude.txt".to_string(),
        "--ipset-exclude={LISTS}ipset-exclude-user.txt".to_string(),
        "--new".to_string(),
        "--template=h".to_string(),
        "--hostlist-exclude={LISTS}list-exclude.txt".to_string(),
        "--hostlist-exclude={LISTS}list-exclude-user.txt".to_string(),
        "--import=i".to_string(),
    ]);
    for profile in &selected {
        args.push("--new".to_string());
        args.extend(profile.args.iter().cloned());
    }

    validate_built(&args, &profiles, true, false)?;

    let mut generated_files: Vec<GeneratedFile> = Vec::new();
    if args.iter().any(|arg| arg.contains(DISCORD_FILE)) {
        generated_files.push(GeneratedFile {
            file_name: DISCORD_FILE.to_string(),
            contents: domains_contents(&discord_domains),
        });
    }
    if args.iter().any(|arg| arg.contains(IPSET_EXCLUDE_FILE)) {
        generated_files.push(GeneratedFile {
            file_name: IPSET_EXCLUDE_FILE.to_string(),
            contents: domains_contents(&ipset_exclude_domains),
        });
    }
    generated_files.sort_by(|a, b| a.file_name.cmp(&b.file_name));

    let mix_key = hash_hex(
        format!(
            "{:?}|{:?}|{:?}|{:?}|{}|{:?}",
            selection,
            options,
            discord_domains,
            ipset_exclude_domains,
            args.join("\0"),
            generated_files
        )
        .as_bytes(),
    );
    Ok(BuiltMix {
        args,
        profiles,
        generated_files,
        warnings,
        mix_key,
    })
}

fn classify_profile(preset_id: &str, args: &[String]) -> Result<ClassifiedProfile, MixError> {
    let unknown = || MixError::UnknownProfile {
        preset: preset_id.to_string(),
        profile: args.join(" "),
    };
    if !args.iter().any(|arg| arg.starts_with("--lua-desync=")) {
        return Err(unknown());
    }
    if args
        .iter()
        .any(|arg| is_global_arg(arg) || arg.starts_with("--wf-") || arg.starts_with("--template="))
    {
        return Err(unknown());
    }
    for arg in args {
        if arg
            .strip_prefix("--import=")
            .is_some_and(|import| import != "h" && import != "i")
        {
            return Err(unknown());
        }
    }

    let tcp = merged_filter_ports(args, "--filter-tcp=").map_err(|_| unknown())?;
    let udp = merged_filter_ports(args, "--filter-udp=").map_err(|_| unknown())?;
    let l7: BTreeSet<String> = arg_values(args, "--filter-l7=")
        .iter()
        .flat_map(|value| value.split(',').map(|item| item.to_string()))
        .collect();
    let hostlists: BTreeSet<&str> = arg_values(args, "--hostlist=").into_iter().collect();
    let domains: BTreeSet<&str> = arg_values(args, "--hostlist-domains=")
        .into_iter()
        .collect();
    let ipsets: BTreeSet<&str> = arg_values(args, "--ipset=").into_iter().collect();
    let general_hostlists: BTreeSet<&str> =
        ["{LISTS}list-general.txt", "{LISTS}list-general-user.txt"]
            .into_iter()
            .collect();
    let combined_hostlists: BTreeSet<&str> = [
        "{LISTS}list-general.txt",
        "{LISTS}list-general-user.txt",
        "{LISTS}list-google.txt",
    ]
    .into_iter()
    .collect();
    let google_hostlists: BTreeSet<&str> = ["{LISTS}list-google.txt"].into_iter().collect();
    let discord_media: BTreeSet<&str> = ["discord.media"].into_iter().collect();
    let googlevideo: BTreeSet<&str> = ["googlevideo.com"].into_iter().collect();
    let ipset_all: BTreeSet<&str> = ["{LISTS}ipset-all.txt"].into_iter().collect();

    let role = if udp == DISCORD_UDP_PORTS.to_vec()
        && l7.contains("discord")
        && hostlists.is_empty()
        && domains.is_empty()
        && ipsets.is_empty()
    {
        ProfileRole::DiscordUdp
    } else if tcp == MEDIA_PORTS.to_vec()
        && domains == discord_media
        && hostlists.is_empty()
        && ipsets.is_empty()
    {
        ProfileRole::DiscordMediaTcp
    } else if tcp == vec![(443, 443)]
        && domains == googlevideo
        && hostlists.is_empty()
        && ipsets.is_empty()
    {
        ProfileRole::GoogleVideoTcp
    } else if tcp == vec![(443, 443)]
        && hostlists == google_hostlists
        && domains.is_empty()
        && ipsets.is_empty()
    {
        ProfileRole::GoogleTcp
    } else if tcp
        == vec![
            (80, 80),
            (443, 443),
            (2053, 2053),
            (2083, 2083),
            (2087, 2087),
            (2096, 2096),
            (8443, 8443),
        ]
        && hostlists == combined_hostlists
        && domains.is_empty()
        && ipsets.is_empty()
    {
        ProfileRole::CombinedTcp
    } else if tcp == vec![(80, 80), (443, 443)]
        && hostlists == general_hostlists
        && domains.is_empty()
        && ipsets.is_empty()
    {
        ProfileRole::GeneralTcp
    } else if hostlists == general_hostlists
        && domains.is_empty()
        && ipsets.is_empty()
        && tcp.is_empty()
        && (udp == vec![(443, 443)] || (udp.is_empty() && l7.contains("quic")))
    {
        ProfileRole::QuicGeneral
    } else if udp == vec![(443, 443)]
        && ipsets == ipset_all
        && hostlists.is_empty()
        && domains.is_empty()
    {
        ProfileRole::IpsetQuic
    } else if tcp == vec![(80, 80), (443, 443), (8443, 8443)]
        && ipsets == ipset_all
        && hostlists.is_empty()
        && domains.is_empty()
    {
        ProfileRole::IpsetTcp
    } else {
        return Err(unknown());
    };

    let transport_matches_role = match role {
        ProfileRole::DiscordUdp => {
            tcp.is_empty()
                && l7
                    .iter()
                    .all(|item| matches!(item.as_str(), "discord" | "stun" | "unknown"))
        }
        ProfileRole::QuicGeneral | ProfileRole::IpsetQuic => {
            tcp.is_empty() && l7.iter().all(|item| item == "quic")
        }
        ProfileRole::DiscordMediaTcp
        | ProfileRole::GoogleVideoTcp
        | ProfileRole::GoogleTcp
        | ProfileRole::GeneralTcp
        | ProfileRole::CombinedTcp
        | ProfileRole::IpsetTcp => udp.is_empty() && l7.is_empty(),
        ProfileRole::DiscordQuicClone
        | ProfileRole::YoutubeQuicClone
        | ProfileRole::DiscordTcpClone => false,
    };
    if !transport_matches_role {
        return Err(unknown());
    }

    Ok(ClassifiedProfile {
        role,
        args: args.to_vec(),
        udp: role.is_udp(),
    })
}

fn process_global_arg(preset_id: &str, arg: &str, globals: &mut GlobalAcc) -> Result<(), MixError> {
    if let Some(value) = arg.strip_prefix("--wf-tcp-out=") {
        if globals.wf_tcp.is_some() {
            return Err(MixError::InvalidPreset {
                preset: preset_id.to_string(),
                detail: "duplicate --wf-tcp-out".to_string(),
            });
        }
        parse_port_list(value).map_err(|_| MixError::InvalidPreset {
            preset: preset_id.to_string(),
            detail: format!("invalid --wf-tcp-out value {value}"),
        })?;
        globals.wf_tcp = Some(value.to_string());
    } else if let Some(value) = arg.strip_prefix("--wf-udp-out=") {
        if globals.wf_udp.is_some() {
            return Err(MixError::InvalidPreset {
                preset: preset_id.to_string(),
                detail: "duplicate --wf-udp-out".to_string(),
            });
        }
        parse_port_list(value).map_err(|_| MixError::InvalidPreset {
            preset: preset_id.to_string(),
            detail: format!("invalid --wf-udp-out value {value}"),
        })?;
        globals.wf_udp = Some(value.to_string());
    } else if let Some(value) = arg.strip_prefix("--blob=") {
        let (name, blob_value) = value
            .split_once(':')
            .ok_or_else(|| MixError::InvalidPreset {
                preset: preset_id.to_string(),
                detail: format!("invalid blob definition {arg}"),
            })?;
        if name.is_empty()
            || blob_value.is_empty()
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        {
            return Err(MixError::InvalidPreset {
                preset: preset_id.to_string(),
                detail: format!("invalid blob definition {arg}"),
            });
        }
        if let Some(existing) = globals.blobs.iter().find(|blob| blob.name == name) {
            if existing.value != blob_value {
                return Err(MixError::BlobConflict {
                    name: name.to_string(),
                    detail: format!(
                        "preset {preset_id} defines the same blob with different values"
                    ),
                });
            }
        } else {
            globals.blobs.push(BlobDefinition {
                name: name.to_string(),
                value: blob_value.to_string(),
            });
        }
    } else if arg.starts_with("--lua-init=") {
        if globals.lua_inits.iter().any(|item| item == arg) {
            return Err(MixError::InvalidPreset {
                preset: preset_id.to_string(),
                detail: format!("duplicate lua-init {arg}"),
            });
        }
        globals.lua_inits.push(arg.to_string());
    } else if arg.starts_with("--ipcache-") {
        if !globals.ipcache_args.iter().any(|item| item == arg) {
            globals.ipcache_args.push(arg.to_string());
        }
    } else {
        return Err(MixError::UnknownGlobal {
            preset: preset_id.to_string(),
            arg: arg.to_string(),
        });
    }
    Ok(())
}

fn is_global_arg(arg: &str) -> bool {
    arg.starts_with("--wf-tcp-out=")
        || arg.starts_with("--wf-udp-out=")
        || arg.starts_with("--blob=")
        || arg.starts_with("--lua-init=")
        || arg.starts_with("--ipcache-")
}

fn is_template_or_global_segment(segment: &[String]) -> bool {
    segment.iter().any(|arg| arg.starts_with("--template="))
        || segment.iter().all(|arg| is_global_arg(arg))
}

fn split_segments(args: &[String]) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = vec![Vec::new()];
    for arg in args {
        if arg == "--new" {
            segments.push(Vec::new());
        } else if let Some(segment) = segments.last_mut() {
            segment.push(arg.clone());
        }
    }
    segments
}

fn arg_values<'a>(args: &'a [String], prefix: &str) -> Vec<&'a str> {
    args.iter()
        .filter_map(|arg| arg.strip_prefix(prefix))
        .collect()
}

fn make_selected(
    profile: &ClassifiedProfile,
    group: MixGroup,
    source_preset: &str,
    synthesized: bool,
) -> SelectedProfile {
    SelectedProfile {
        provenance: ProfileProvenance {
            role: profile.role,
            group,
            source_preset: source_preset.to_string(),
            synthesized,
            udp: profile.udp,
        },
        args: normalize_imports(&profile.args),
    }
}

fn require_profile(
    classified: &ClassifiedPreset,
    role: ProfileRole,
    group: MixGroup,
) -> Result<SelectedProfile, MixError> {
    let profile = classified
        .profile(role)
        .ok_or_else(|| MixError::MissingProfile {
            group,
            preset: classified.id.clone(),
            role,
        })?;
    Ok(make_selected(profile, group, &classified.id, false))
}

fn clone_profile(
    classified: &ClassifiedPreset,
    source_role: ProfileRole,
    new_role: ProfileRole,
    group: MixGroup,
    replacements: &[String],
) -> Result<SelectedProfile, MixError> {
    let profile = classified
        .profile(source_role)
        .ok_or_else(|| MixError::MissingProfile {
            group,
            preset: classified.id.clone(),
            role: source_role,
        })?;
    Ok(SelectedProfile {
        provenance: ProfileProvenance {
            role: new_role,
            group,
            source_preset: classified.id.clone(),
            synthesized: true,
            udp: new_role.is_udp(),
        },
        args: normalize_imports(&replace_selectors(&profile.args, replacements)?),
    })
}

fn synthesize_alt5(
    classified: &ClassifiedPreset,
    group: MixGroup,
    role: ProfileRole,
    filter_tcp: &str,
    replacements: &[String],
) -> Result<SelectedProfile, MixError> {
    let profile = classified
        .profile(ProfileRole::CombinedTcp)
        .ok_or_else(|| MixError::MissingProfile {
            group,
            preset: classified.id.clone(),
            role: ProfileRole::CombinedTcp,
        })?;
    let args = replace_filter_tcp(&profile.args, filter_tcp);
    Ok(SelectedProfile {
        provenance: ProfileProvenance {
            role,
            group,
            source_preset: classified.id.clone(),
            synthesized: true,
            udp: role.is_udp(),
        },
        args: normalize_imports(&replace_selectors(&args, replacements)?),
    })
}

fn replace_selectors(args: &[String], replacements: &[String]) -> Result<Vec<String>, MixError> {
    let mut out: Vec<String> = Vec::new();
    let mut inserted = false;
    for arg in args {
        if arg.starts_with("--hostlist=") || arg.starts_with("--hostlist-domains=") {
            if !inserted {
                out.extend(replacements.iter().cloned());
                inserted = true;
            }
        } else {
            out.push(arg.clone());
        }
    }
    if !inserted {
        return Err(MixError::Validation {
            detail: "profile has no hostlist selector to scope".to_string(),
        });
    }
    Ok(out)
}

fn replace_filter_tcp(args: &[String], filter_tcp: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut inserted = false;
    for arg in args {
        if arg.starts_with("--filter-tcp=") {
            if !inserted {
                out.push(format!("--filter-tcp={filter_tcp}"));
                inserted = true;
            }
        } else {
            out.push(arg.clone());
        }
    }
    if !inserted {
        out.insert(0, format!("--filter-tcp={filter_tcp}"));
    }
    out
}

fn normalize_imports(args: &[String]) -> Vec<String> {
    let has_h = args.iter().any(|arg| arg == "--import=h");
    let mut seen: BTreeSet<String> = BTreeSet::new();
    args.iter()
        .filter(|arg| {
            if has_h && arg.as_str() == "--import=i" {
                return false;
            }
            if arg.starts_with("--import=") {
                return seen.insert((*arg).clone());
            }
            true
        })
        .cloned()
        .collect()
}

fn insert_ipset_exclude(args: &mut Vec<String>) {
    let exclude = format!("--hostlist-exclude={{LISTS}}{IPSET_EXCLUDE_FILE}");
    if args.iter().any(|arg| arg == &exclude) {
        return;
    }
    let position = args
        .iter()
        .position(|arg| arg.starts_with("--payload=") || arg.starts_with("--lua-desync="))
        .unwrap_or(args.len());
    args.insert(position, exclude);
}

fn process_blobs(
    selected: &mut [SelectedProfile],
    contributing: &[&ClassifiedPreset],
) -> Result<Vec<String>, MixError> {
    let mut referenced: BTreeSet<(String, String, String)> = BTreeSet::new();
    for profile in selected.iter() {
        let refs = blob_refs(&profile.args);
        if let Some(classified) = contributing
            .iter()
            .find(|classified| classified.id == profile.provenance.source_preset)
        {
            for blob in &classified.blobs {
                if refs.contains(&blob.name) {
                    referenced.insert((
                        classified.id.clone(),
                        blob.name.clone(),
                        blob.value.clone(),
                    ));
                }
            }
        }
    }

    let mut values_by_name: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, name, value) in &referenced {
        values_by_name
            .entry(name.clone())
            .or_default()
            .insert(value.clone());
    }
    let explicit_names: BTreeSet<String> = contributing
        .iter()
        .flat_map(|classified| classified.blobs.iter().map(|blob| blob.name.clone()))
        .collect();
    let referenced_names: BTreeSet<String> = values_by_name.keys().cloned().collect();

    let mut final_by_name_value: BTreeMap<(String, String), String> = BTreeMap::new();
    for (name, values) in &values_by_name {
        for value in values {
            let final_name = if values.len() > 1 {
                format!("{}_{}", name, &hash_hex(value.as_bytes())[..8])
            } else {
                name.clone()
            };
            if final_name != *name
                && (explicit_names.contains(&final_name) || referenced_names.contains(&final_name))
            {
                return Err(MixError::BlobConflict {
                    name: name.clone(),
                    detail: format!("renamed blob {final_name} collides with an existing blob"),
                });
            }
            final_by_name_value.insert((name.clone(), value.clone()), final_name);
        }
    }

    let mut final_values: BTreeMap<String, String> = BTreeMap::new();
    for ((name, value), final_name) in &final_by_name_value {
        if let Some(existing) = final_values.get(final_name) {
            if existing != value {
                return Err(MixError::BlobConflict {
                    name: name.clone(),
                    detail: format!("renamed blob {final_name} collides with another value"),
                });
            }
        } else {
            final_values.insert(final_name.clone(), value.clone());
        }
    }

    for profile in selected.iter_mut() {
        let rewrites: Vec<(String, String)> = referenced
            .iter()
            .filter(|(source, _, _)| source == &profile.provenance.source_preset)
            .filter_map(|(_, name, value)| {
                let final_name = final_by_name_value.get(&(name.clone(), value.clone()))?;
                if final_name != name {
                    Some((name.clone(), final_name.clone()))
                } else {
                    None
                }
            })
            .collect();
        for (old_name, new_name) in rewrites {
            for arg in &mut profile.args {
                *arg = rewrite_blob_ref(arg, &old_name, &new_name);
            }
        }
    }

    Ok(final_values
        .into_iter()
        .map(|(name, value)| format!("--blob={name}:{value}"))
        .collect())
}

fn blob_refs(args: &[String]) -> BTreeSet<String> {
    let mut refs: BTreeSet<String> = BTreeSet::new();
    for arg in args {
        for part in arg.split(':') {
            for key in ["blob=", "seqovl_pattern=", "pattern="] {
                if let Some(value) = part.strip_prefix(key).filter(|value| !value.is_empty()) {
                    refs.insert(value.to_string());
                }
            }
        }
    }
    refs
}

fn rewrite_blob_ref(arg: &str, old_name: &str, new_name: &str) -> String {
    arg.split(':')
        .map(|part| {
            for key in ["blob=", "seqovl_pattern=", "pattern="] {
                if part == format!("{key}{old_name}") {
                    return format!("{key}{new_name}");
                }
            }
            part.to_string()
        })
        .collect::<Vec<String>>()
        .join(":")
}

fn wf_union(selected: &[SelectedProfile]) -> Result<(String, Option<String>), MixError> {
    let mut tcp: Vec<(u16, u16)> = Vec::new();
    let mut udp: Vec<(u16, u16)> = Vec::new();
    for profile in selected {
        for value in arg_values(&profile.args, "--filter-tcp=") {
            tcp.extend(parse_port_list(value)?);
        }
        for value in arg_values(&profile.args, "--filter-udp=") {
            udp.extend(parse_port_list(value)?);
        }
        let l7_quic = arg_values(&profile.args, "--filter-l7=")
            .iter()
            .any(|value| value.split(',').any(|item| item == "quic"));
        if l7_quic {
            udp.push((443, 443));
        }
    }
    if tcp.is_empty() {
        return Err(MixError::Validation {
            detail: "selected profiles have no TCP filter".to_string(),
        });
    }
    let udp = if udp.is_empty() {
        None
    } else {
        Some(format_intervals(&merge_intervals(udp)))
    };
    Ok((format_intervals(&merge_intervals(tcp)), udp))
}

fn merged_filter_ports(args: &[String], prefix: &str) -> Result<Vec<(u16, u16)>, MixError> {
    let mut intervals: Vec<(u16, u16)> = Vec::new();
    for value in arg_values(args, prefix) {
        intervals.extend(parse_port_list(value)?);
    }
    Ok(merge_intervals(intervals))
}

fn parse_port_list(value: &str) -> Result<Vec<(u16, u16)>, MixError> {
    let mut intervals: Vec<(u16, u16)> = Vec::new();
    for part in value.split(',') {
        if part.is_empty() {
            return Err(MixError::Validation {
                detail: format!("invalid port list {value}"),
            });
        }
        let (start, end) = if let Some((start, end)) = part.split_once('-') {
            (start, end)
        } else {
            (part, part)
        };
        let start: u16 = start.parse().map_err(|_| MixError::Validation {
            detail: format!("invalid port list {value}"),
        })?;
        let end: u16 = end.parse().map_err(|_| MixError::Validation {
            detail: format!("invalid port list {value}"),
        })?;
        if start == 0 || end == 0 || start > end {
            return Err(MixError::Validation {
                detail: format!("invalid port range {part}"),
            });
        }
        intervals.push((start, end));
    }
    Ok(intervals)
}

fn merge_intervals(mut intervals: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    intervals.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for interval in intervals {
        match merged.last_mut() {
            Some(last) if interval.0 <= last.1.saturating_add(1) => {
                last.1 = last.1.max(interval.1);
                continue;
            }
            _ => {}
        }
        merged.push(interval);
    }
    merged
}

fn format_intervals(intervals: &[(u16, u16)]) -> String {
    intervals
        .iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect::<Vec<String>>()
        .join(",")
}

fn normalize_domains(domains: &[String]) -> Result<Vec<String>, MixError> {
    let mut normalized: BTreeSet<String> = BTreeSet::new();
    for raw in domains {
        let invalid = |reason: &str| MixError::InvalidDomain {
            domain: raw.clone(),
            reason: reason.to_string(),
        };
        if raw.is_empty() || raw.trim() != raw {
            return Err(invalid("domain is empty or has surrounding whitespace"));
        }
        if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(invalid("domain contains whitespace or control characters"));
        }
        if raw.contains(['/', '\\', ':', '?', '#', '@', '*', '_']) {
            return Err(invalid("domain contains path or URL characters"));
        }
        let domain = raw.to_ascii_lowercase();
        if domain.len() > 253 || domain.starts_with('.') || domain.ends_with('.') {
            return Err(invalid("domain length or dot placement is invalid"));
        }
        for label in domain.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
            {
                return Err(invalid("domain label is invalid"));
            }
        }
        normalized.insert(domain);
    }
    Ok(normalized.into_iter().collect())
}

fn domains_contents(domains: &[String]) -> String {
    if domains.is_empty() {
        String::new()
    } else {
        format!("{}\n", domains.join("\n"))
    }
}

fn validate_placeholders(arg: &str) -> Result<(), MixError> {
    let mut rest = arg;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            break;
        };
        let name = &after[..end];
        if !name.is_empty()
            && name.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_')
            && !matches!(name, "LUA" | "LISTS" | "BIN")
        {
            return Err(MixError::Validation {
                detail: format!("unknown placeholder {{{name}}} in argument {arg}"),
            });
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

fn validate_built(
    args: &[String],
    profiles: &[ProfileProvenance],
    check_order: bool,
    allow_trailing_empty: bool,
) -> Result<(), MixError> {
    let wf_tcp = args
        .iter()
        .filter(|arg| arg.starts_with("--wf-tcp-out="))
        .count();
    let wf_udp = args
        .iter()
        .filter(|arg| arg.starts_with("--wf-udp-out="))
        .count();
    if wf_tcp != 1 || wf_udp > 1 {
        return Err(MixError::Validation {
            detail: format!(
                "expected one --wf-tcp-out and at most one --wf-udp-out, got {wf_tcp}/{wf_udp}"
            ),
        });
    }
    let template_i = args
        .iter()
        .filter(|arg| arg.as_str() == "--template=i")
        .count();
    let template_h = args
        .iter()
        .filter(|arg| arg.as_str() == "--template=h")
        .count();
    if template_i != 1 || template_h != 1 {
        return Err(MixError::Validation {
            detail: format!("templates must be defined once, got i={template_i}, h={template_h}"),
        });
    }
    for arg in args {
        validate_placeholders(arg)?;
        if let Some(import) = arg
            .strip_prefix("--import=")
            .filter(|import| *import != "i" && *import != "h")
        {
            return Err(MixError::Validation {
                detail: format!("import references undefined template {import}"),
            });
        }
    }

    let mut seen_roles: BTreeSet<ProfileRole> = BTreeSet::new();
    for profile in profiles {
        if !seen_roles.insert(profile.role) {
            return Err(MixError::Validation {
                detail: format!("duplicate role {} in built mix", profile.role),
            });
        }
    }
    if check_order {
        for pair in profiles.windows(2) {
            if pair[0].role.rank() >= pair[1].role.rank() {
                return Err(MixError::Validation {
                    detail: format!(
                        "profile order invariant violated: {} before {}",
                        pair[0].role, pair[1].role
                    ),
                });
            }
        }
    }

    let segments = split_segments(args);
    let mut profile_segments = 0usize;
    for (index, segment) in segments.iter().enumerate() {
        if segment.is_empty() {
            if allow_trailing_empty && index + 1 == segments.len() {
                continue;
            }
            return Err(MixError::Validation {
                detail: "empty profile segment in built mix".to_string(),
            });
        }
        if !is_template_or_global_segment(segment) {
            profile_segments += 1;
        }
    }
    if profile_segments != profiles.len() {
        return Err(MixError::Validation {
            detail: format!(
                "profile segment count {profile_segments} does not match provenance {}",
                profiles.len()
            ),
        });
    }

    let estimated_len: usize = args.iter().map(|arg| arg.len() + 1).sum::<usize>() + 32;
    if estimated_len > MAX_ARGS_LEN {
        return Err(MixError::ArgsTooLong {
            len: estimated_len,
            limit: MAX_ARGS_LEN,
        });
    }
    Ok(())
}

fn hash_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::manifest::Manifest;

    fn manifest() -> Manifest {
        serde_json::from_str(include_str!("../../../assets/manifest.json")).unwrap()
    }

    fn preset<'a>(manifest: &'a Manifest, id: &str) -> &'a StrategyPreset {
        manifest
            .strategies
            .iter()
            .find(|preset| preset.id == id)
            .unwrap()
    }

    fn selection(youtube_google: &str, discord: &str, general: &str) -> MixSelection {
        MixSelection {
            youtube_google: youtube_google.to_string(),
            discord: discord.to_string(),
            general: general.to_string(),
        }
    }

    fn domains() -> MixDomains {
        MixDomains {
            discord: vec![
                "discord.com".to_string(),
                "discord.gg".to_string(),
                "discord.media".to_string(),
                "discordapp.com".to_string(),
            ],
            ipset_exclude: vec!["example.com".to_string()],
        }
    }

    fn options(scoped_clones: bool, allow_alt5_scoped_clone: bool) -> MixOptions {
        MixOptions {
            scoped_clones,
            allow_alt5_scoped_clone,
        }
    }

    fn build_ids(
        manifest: &Manifest,
        youtube_google: &str,
        discord: &str,
        general: &str,
        options: MixOptions,
    ) -> Result<BuiltMix, MixError> {
        build_mix(
            &manifest.strategies,
            &selection(youtube_google, discord, general),
            &domains(),
            &options,
        )
    }

    fn roles(built: &BuiltMix) -> Vec<ProfileRole> {
        built.profiles.iter().map(|profile| profile.role).collect()
    }

    fn segment_with(args: &[String], needle: &str) -> Vec<String> {
        split_segments(args)
            .into_iter()
            .find(|segment| segment.iter().any(|arg| arg.contains(needle)))
            .unwrap_or_default()
    }

    fn blob_ref(segment: &[String]) -> String {
        segment
            .iter()
            .flat_map(|arg| arg.split(':'))
            .find_map(|part| part.strip_prefix("blob=").map(|value| value.to_string()))
            .unwrap_or_default()
    }

    #[test]
    fn classification_and_identity_for_all_21_presets() {
        let manifest = manifest();
        assert_eq!(manifest.strategies.len(), 21);
        for preset in &manifest.strategies {
            let classified = classify_preset(preset).unwrap();
            let classified_roles: BTreeSet<ProfileRole> = classified
                .profiles
                .iter()
                .map(|profile| profile.role)
                .collect();
            assert!(
                classified_roles.contains(&ProfileRole::QuicGeneral),
                "{}",
                preset.id
            );
            assert!(
                classified_roles.contains(&ProfileRole::DiscordUdp),
                "{}",
                preset.id
            );
            assert!(
                classified_roles.contains(&ProfileRole::IpsetQuic),
                "{}",
                preset.id
            );
            if preset.id == "flowseal-alt5" {
                assert!(classified_roles.contains(&ProfileRole::CombinedTcp));
                assert!(!classified_roles.contains(&ProfileRole::DiscordMediaTcp));
                assert!(!classified_roles.contains(&ProfileRole::GoogleTcp));
                assert!(!classified_roles.contains(&ProfileRole::IpsetTcp));
            } else {
                assert!(
                    classified_roles.contains(&ProfileRole::DiscordMediaTcp),
                    "{}",
                    preset.id
                );
                assert!(
                    classified_roles.contains(&ProfileRole::GoogleTcp),
                    "{}",
                    preset.id
                );
                assert!(
                    classified_roles.contains(&ProfileRole::GeneralTcp),
                    "{}",
                    preset.id
                );
                assert!(
                    classified_roles.contains(&ProfileRole::IpsetTcp),
                    "{}",
                    preset.id
                );
            }

            let built = build_ids(
                &manifest,
                &preset.id,
                &preset.id,
                &preset.id,
                options(true, false),
            )
            .unwrap();
            assert_eq!(built.args, preset.args, "identity args for {}", preset.id);
            assert!(built.generated_files.is_empty());
            assert!(built.warnings.is_empty());
            assert_eq!(built.profiles.len(), classified.profiles.len());
        }
    }

    #[test]
    fn typical_mix_alt9_alt12_general_order_and_provenance() {
        let manifest = manifest();
        let built = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-alt12",
            "flowseal-general",
            options(true, false),
        )
        .unwrap();
        assert_eq!(
            roles(&built),
            vec![
                ProfileRole::DiscordUdp,
                ProfileRole::DiscordQuicClone,
                ProfileRole::YoutubeQuicClone,
                ProfileRole::DiscordMediaTcp,
                ProfileRole::DiscordTcpClone,
                ProfileRole::GoogleVideoTcp,
                ProfileRole::GoogleTcp,
                ProfileRole::QuicGeneral,
                ProfileRole::GeneralTcp,
                ProfileRole::IpsetQuic,
                ProfileRole::IpsetTcp,
            ]
        );
        assert_eq!(built.profiles[0].source_preset, "flowseal-alt12");
        assert_eq!(built.profiles[2].source_preset, "flowseal-alt9");
        assert!(built.profiles[1].synthesized);
        assert!(built.profiles[2].synthesized);
        assert!(built.profiles[4].synthesized);
        assert_eq!(built.profiles[8].source_preset, "flowseal-general");
        assert!(
            built
                .args
                .contains(&"--wf-tcp-out=80,443,2053,2083,2087,2096,8443".to_string())
        );
        assert!(
            built
                .args
                .contains(&"--wf-udp-out=443,19294-19344,50000-50100".to_string())
        );
        assert_ne!(built.args.last().map(String::as_str), Some("--new"));
        assert!(!built.args.windows(2).any(|pair| pair == ["--new", "--new"]));
        assert_eq!(built.generated_files.len(), 2);
    }

    #[test]
    fn exp_in_each_role() {
        let manifest = manifest();

        let yt_exp = build_ids(
            &manifest,
            "flowseal-exp",
            "flowseal-alt12",
            "flowseal-general",
            options(true, false),
        )
        .unwrap();
        assert!(roles(&yt_exp).contains(&ProfileRole::GoogleVideoTcp));
        let youtube_clone = segment_with(&yt_exp.args, "--hostlist-domains=googlevideo.com");
        assert!(youtube_clone.contains(&"--filter-l7=quic".to_string()));
        assert!(
            yt_exp
                .args
                .contains(&"--lua-init=zero256=string.rep(string.char(0),256)".to_string())
        );
        assert!(yt_exp.args.contains(&"--blob=zero4:0x00000000".to_string()));

        let discord_exp = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-exp",
            "flowseal-general",
            options(true, false),
        )
        .unwrap();
        let discord_clone = segment_with(&discord_exp.args, DISCORD_FILE);
        assert!(discord_clone.contains(&"--filter-l7=quic".to_string()));
        assert!(
            discord_exp
                .args
                .contains(&"--lua-init=zero256=string.rep(string.char(0),256)".to_string())
        );

        let general_exp = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-alt12",
            "flowseal-exp",
            options(true, false),
        )
        .unwrap();
        let quic_general = segment_with(&general_exp.args, "--filter-l7=quic");
        assert!(
            quic_general
                .iter()
                .any(|arg| arg.contains("list-general.txt"))
        );
        let ipset_tcp = split_segments(&general_exp.args)
            .into_iter()
            .find(|segment| {
                segment.iter().any(|arg| arg == "--filter-tcp=80,443,8443")
                    && segment.iter().any(|arg| arg.contains("ipset-all.txt"))
            })
            .unwrap();
        assert!(ipset_tcp.contains(&"--hostlist-exclude-domains=fonts.googleapis.com".to_string()));
        assert!(ipset_tcp.iter().any(|arg| arg.contains(IPSET_EXCLUDE_FILE)));
        assert!(!ipset_tcp.contains(&"--import=i".to_string()));
    }

    #[test]
    fn alt5_in_each_role_with_and_without_option() {
        let manifest = manifest();

        let general_alt5 = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-alt12",
            "flowseal-alt5",
            options(true, false),
        )
        .unwrap();
        assert!(roles(&general_alt5).contains(&ProfileRole::CombinedTcp));
        assert!(!roles(&general_alt5).contains(&ProfileRole::IpsetTcp));
        assert!(
            general_alt5
                .args
                .contains(&"--ipcache-hostname=1".to_string())
        );
        assert!(
            general_alt5
                .warnings
                .iter()
                .any(|warning| warning.contains("ipset TCP"))
        );
        assert!(
            general_alt5
                .warnings
                .iter()
                .any(|warning| warning.contains("ipcache"))
        );

        let yt_error = build_ids(
            &manifest,
            "flowseal-alt5",
            "flowseal-alt12",
            "flowseal-general",
            options(true, false),
        )
        .unwrap_err();
        assert!(matches!(
            yt_error,
            MixError::MissingProfile {
                group: MixGroup::YoutubeGoogle,
                role: ProfileRole::GoogleTcp,
                ..
            }
        ));
        let yt_alt5 = build_ids(
            &manifest,
            "flowseal-alt5",
            "flowseal-alt12",
            "flowseal-general",
            options(true, true),
        )
        .unwrap();
        let google = yt_alt5
            .profiles
            .iter()
            .find(|profile| profile.role == ProfileRole::GoogleTcp)
            .unwrap();
        assert!(google.synthesized);
        let google_segment = segment_with(&yt_alt5.args, "list-google.txt");
        assert!(google_segment.contains(&"--filter-tcp=443".to_string()));
        assert!(
            !google_segment
                .iter()
                .any(|arg| arg.contains("list-general"))
        );
        assert!(!yt_alt5.args.iter().any(|arg| arg.starts_with("--ipcache-")));
        assert!(
            yt_alt5
                .warnings
                .iter()
                .any(|warning| warning.contains("synthesized"))
        );

        let discord_error = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-alt5",
            "flowseal-general",
            options(true, false),
        )
        .unwrap_err();
        assert!(matches!(
            discord_error,
            MixError::MissingProfile {
                group: MixGroup::Discord,
                role: ProfileRole::DiscordMediaTcp,
                ..
            }
        ));
        let discord_alt5 = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-alt5",
            "flowseal-general",
            options(true, true),
        )
        .unwrap();
        assert!(!roles(&discord_alt5).contains(&ProfileRole::DiscordMediaTcp));
        let discord_clone = discord_alt5
            .profiles
            .iter()
            .find(|profile| profile.role == ProfileRole::DiscordTcpClone)
            .unwrap();
        assert!(discord_clone.synthesized);
        let discord_segment = split_segments(&discord_alt5.args)
            .into_iter()
            .find(|segment| {
                segment.contains(&"--filter-tcp=443,2053,2083,2087,2096,8443".to_string())
                    && segment.iter().any(|arg| arg.contains(DISCORD_FILE))
            })
            .unwrap();
        assert!(
            !discord_segment
                .iter()
                .any(|arg| arg.contains("list-general"))
        );
        assert!(
            discord_alt5
                .warnings
                .iter()
                .any(|warning| warning.contains("synthesized"))
        );
    }

    #[test]
    fn blob_conflict_faketls_alt3_with_alt4_and_exp() {
        let manifest = manifest();
        for youtube in ["flowseal-alt4", "flowseal-exp"] {
            let built = build_ids(
                &manifest,
                youtube,
                "flowseal-faketls-auto-alt3",
                "flowseal-general",
                options(true, false),
            )
            .unwrap();
            let blobs: Vec<&String> = built
                .args
                .iter()
                .filter(|arg| arg.starts_with("--blob="))
                .collect();
            assert_eq!(blobs.len(), 2, "{youtube}: {blobs:?}");
            assert!(blobs.iter().all(|arg| arg.starts_with("--blob=zero4_")));
            assert!(!built.args.contains(&"--blob=zero4:0x0F".to_string()));
            assert!(!built.args.contains(&"--blob=zero4:0x00000000".to_string()));
            let google_needle = if youtube == "flowseal-exp" {
                "--hostlist-domains=googlevideo.com"
            } else {
                "list-google.txt"
            };
            let google_segment = split_segments(&built.args)
                .into_iter()
                .find(|segment| {
                    segment.iter().any(|arg| arg.contains(google_needle))
                        && segment.contains(&"--filter-tcp=443".to_string())
                })
                .unwrap();
            let discord_media = segment_with(&built.args, "--hostlist-domains=discord.media");
            assert!(blob_ref(&google_segment).starts_with("zero4_"));
            assert!(blob_ref(&discord_media).starts_with("zero4_"));
            assert_ne!(blob_ref(&google_segment), blob_ref(&discord_media));
        }
    }

    #[test]
    fn lua_extras_alt7_and_exp_are_deduplicated_after_base() {
        let manifest = manifest();
        let built = build_ids(
            &manifest,
            "flowseal-alt7",
            "flowseal-exp",
            "flowseal-general",
            options(true, false),
        )
        .unwrap();
        let position = |needle: &str| built.args.iter().position(|arg| arg == needle).unwrap();
        assert!(position(BASE_LUA[0]) < position(BASE_LUA[1]));
        assert!(position(BASE_LUA[1]) < position(BASE_LUA[2]));
        assert_eq!(
            built
                .args
                .iter()
                .filter(|arg| arg.as_str() == "--lua-init=@{LUA}quic-upgrade.lua")
                .count(),
            1
        );
        assert_eq!(
            built
                .args
                .iter()
                .filter(|arg| arg.as_str() == "--lua-init=zero256=string.rep(string.char(0),256)")
                .count(),
            1
        );
        assert!(position(BASE_LUA[2]) < position("--lua-init=@{LUA}quic-upgrade.lua"));
    }

    #[test]
    fn templates_user_lists_clone_scope_and_ipset_exclude() {
        let manifest = manifest();
        let built = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-alt12",
            "flowseal-exp",
            options(true, false),
        )
        .unwrap();
        assert_eq!(
            built
                .args
                .iter()
                .filter(|arg| arg.as_str() == "--template=i")
                .count(),
            1
        );
        assert_eq!(
            built
                .args
                .iter()
                .filter(|arg| arg.as_str() == "--template=h")
                .count(),
            1
        );
        assert!(
            built
                .args
                .contains(&"--ipset-exclude={LISTS}ipset-exclude-user.txt".to_string())
        );
        assert!(
            built
                .args
                .contains(&"--hostlist-exclude={LISTS}list-exclude-user.txt".to_string())
        );

        let google = segment_with(&built.args, "list-google.txt");
        assert!(!google.contains(&"--import=h".to_string()));
        let general = split_segments(&built.args)
            .into_iter()
            .find(|segment| {
                segment.contains(&"--filter-tcp=80,443".to_string())
                    && segment
                        .iter()
                        .any(|arg| arg.contains("list-general-user.txt"))
            })
            .unwrap();
        assert!(general.contains(&"--import=h".to_string()));
        assert!(!general.contains(&"--import=i".to_string()));

        let discord_tcp_clone = split_segments(&built.args)
            .into_iter()
            .find(|segment| {
                segment.contains(&"--filter-tcp=80,443".to_string())
                    && segment.iter().any(|arg| arg.contains(DISCORD_FILE))
            })
            .unwrap();
        assert!(
            !discord_tcp_clone
                .iter()
                .any(|arg| arg.contains("list-general"))
        );
        assert!(
            roles(&built)
                .iter()
                .position(|role| *role == ProfileRole::DiscordTcpClone)
                .unwrap()
                < roles(&built)
                    .iter()
                    .position(|role| *role == ProfileRole::GeneralTcp)
                    .unwrap()
        );
        assert!(
            roles(&built)
                .iter()
                .position(|role| *role == ProfileRole::YoutubeQuicClone)
                .unwrap()
                < roles(&built)
                    .iter()
                    .position(|role| *role == ProfileRole::QuicGeneral)
                    .unwrap()
        );

        let ipset_quic = split_segments(&built.args)
            .into_iter()
            .find(|segment| {
                segment.contains(&"--filter-udp=443".to_string())
                    && segment.iter().any(|arg| arg.contains("ipset-all.txt"))
            })
            .unwrap();
        assert!(
            ipset_quic
                .iter()
                .any(|arg| arg.contains(IPSET_EXCLUDE_FILE))
        );
    }

    #[test]
    fn scoped_clones_off_and_group_equal_general() {
        let manifest = manifest();
        let no_clones = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-alt12",
            "flowseal-general",
            options(false, false),
        )
        .unwrap();
        assert!(!roles(&no_clones).contains(&ProfileRole::DiscordQuicClone));
        assert!(!roles(&no_clones).contains(&ProfileRole::DiscordTcpClone));
        assert!(!roles(&no_clones).contains(&ProfileRole::YoutubeQuicClone));
        assert!(
            no_clones
                .warnings
                .iter()
                .any(|warning| warning.contains("Discord TCP/QUIC"))
        );
        assert!(
            no_clones
                .warnings
                .iter()
                .any(|warning| warning.contains("googlevideo QUIC"))
        );
        assert!(
            !no_clones
                .generated_files
                .iter()
                .any(|file| file.file_name == DISCORD_FILE)
        );

        let yt_is_general = build_ids(
            &manifest,
            "flowseal-general",
            "flowseal-alt12",
            "flowseal-general",
            options(true, false),
        )
        .unwrap();
        assert!(!roles(&yt_is_general).contains(&ProfileRole::YoutubeQuicClone));
        assert!(roles(&yt_is_general).contains(&ProfileRole::DiscordQuicClone));
        assert!(roles(&yt_is_general).contains(&ProfileRole::DiscordTcpClone));
    }

    #[test]
    fn without_udp_removes_exp_l7_quic_and_wf_udp() {
        let manifest = manifest();
        let built = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-alt12",
            "flowseal-exp",
            options(true, false),
        )
        .unwrap();
        let tcp_only = built.without_udp().unwrap();
        assert!(tcp_only.profiles.iter().all(|profile| !profile.udp));
        assert!(!roles(&tcp_only).contains(&ProfileRole::QuicGeneral));
        assert!(!roles(&tcp_only).contains(&ProfileRole::IpsetQuic));
        assert!(!roles(&tcp_only).contains(&ProfileRole::DiscordUdp));
        assert!(
            !tcp_only
                .args
                .iter()
                .any(|arg| arg.starts_with("--wf-udp-out="))
        );
        assert!(!tcp_only.args.iter().any(|arg| arg == "--filter-l7=quic"));
        assert_ne!(tcp_only.args.last().map(String::as_str), Some("--new"));
        assert!(
            !tcp_only
                .args
                .windows(2)
                .any(|pair| pair == ["--new", "--new"])
        );
    }

    #[test]
    fn negative_mutations_of_real_preset() {
        let manifest = manifest();

        let mut unknown = preset(&manifest, "flowseal-general").clone();
        unknown.args.extend([
            "--filter-tcp=1234".to_string(),
            "--hostlist={LISTS}list-unknown.txt".to_string(),
            "--payload=tls_client_hello".to_string(),
            "--lua-desync=multisplit".to_string(),
            "--new".to_string(),
        ]);
        assert!(matches!(
            classify_preset(&unknown),
            Err(MixError::UnknownProfile { .. })
        ));

        let mut wf_raw = preset(&manifest, "flowseal-general").clone();
        wf_raw.args.insert(0, "--wf-raw=1".to_string());
        assert!(matches!(
            classify_preset(&wf_raw),
            Err(MixError::UnknownGlobal { .. })
        ));

        let mut duplicate_google = preset(&manifest, "flowseal-general").clone();
        duplicate_google.args.extend([
            "--filter-tcp=443".to_string(),
            "--hostlist={LISTS}list-google.txt".to_string(),
            "--payload=tls_client_hello".to_string(),
            "--lua-desync=multisplit".to_string(),
            "--new".to_string(),
        ]);
        assert!(matches!(
            classify_preset(&duplicate_google),
            Err(MixError::DuplicateRole {
                role: ProfileRole::GoogleTcp,
                ..
            })
        ));

        let insert_into_profile = |needle: &str, extra: &str| {
            let mut mutated = preset(&manifest, "flowseal-general").clone();
            let position = mutated.args.iter().position(|arg| arg == needle).unwrap();
            mutated.args.insert(position + 1, extra.to_string());
            mutated
        };
        for mutated in [
            insert_into_profile("--filter-tcp=80,443", "--filter-udp=443"),
            insert_into_profile("--filter-tcp=80,443", "--filter-l7=quic"),
            insert_into_profile("--filter-tcp=80,443", "--blob=evil:0x00"),
            insert_into_profile("--filter-tcp=80,443", "--lua-init=@{LUA}evil.lua"),
            insert_into_profile("--filter-tcp=80,443", "--ipcache-hostname=1"),
            insert_into_profile("--filter-tcp=80,443", "--wf-udp-out=443"),
            insert_into_profile("--filter-l7=discord,stun", "--filter-tcp=443"),
            insert_into_profile("--ipset={LISTS}ipset-all.txt", "--filter-tcp=443"),
            insert_into_profile("--filter-udp=443", "--filter-l7=discord"),
        ] {
            assert!(matches!(
                classify_preset(&mutated),
                Err(MixError::UnknownProfile { .. })
            ));
        }

        let mut discord_extra_l7 = preset(&manifest, "flowseal-general").clone();
        for arg in &mut discord_extra_l7.args {
            if arg == "--filter-l7=discord,stun" {
                *arg = "--filter-l7=discord,stun,quic".to_string();
                break;
            }
        }
        assert!(matches!(
            classify_preset(&discord_extra_l7),
            Err(MixError::UnknownProfile { .. })
        ));

        let mut template_conflict = preset(&manifest, "flowseal-general").clone();
        for arg in &mut template_conflict.args {
            if arg == "--hostlist-exclude={LISTS}list-exclude.txt" {
                *arg = "--hostlist-exclude={LISTS}list-other.txt".to_string();
            }
        }
        assert!(matches!(
            classify_preset(&template_conflict),
            Err(MixError::TemplateConflict { .. })
        ));

        let mut strategies = manifest.strategies.clone();
        let discord = strategies
            .iter_mut()
            .find(|preset| preset.id == "flowseal-alt12")
            .unwrap();
        let segments: Vec<Vec<String>> = split_segments(&discord.args)
            .into_iter()
            .filter(|segment| {
                !segment.is_empty()
                    && !segment
                        .iter()
                        .any(|arg| arg.starts_with("--filter-l7=discord"))
            })
            .collect();
        let mut args: Vec<String> = Vec::new();
        for segment in segments {
            args.extend(segment);
            args.push("--new".to_string());
        }
        discord.args = args;
        let error = build_mix(
            &strategies,
            &selection("flowseal-alt9", "flowseal-alt12", "flowseal-general"),
            &domains(),
            &options(true, false),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            MixError::MissingProfile {
                group: MixGroup::Discord,
                role: ProfileRole::DiscordUdp,
                ..
            }
        ));
    }

    #[test]
    fn determinism_generated_domains_and_invalid_domains() {
        let manifest = manifest();
        let first = build_ids(
            &manifest,
            "flowseal-alt9",
            "flowseal-alt12",
            "flowseal-general",
            options(true, false),
        )
        .unwrap();
        let mut reversed = manifest.strategies.clone();
        reversed.reverse();
        let second = build_mix(
            &reversed,
            &selection("flowseal-alt9", "flowseal-alt12", "flowseal-general"),
            &domains(),
            &options(true, false),
        )
        .unwrap();
        assert_eq!(first, second);

        let custom_domains = MixDomains {
            discord: vec![
                "Discord.Media".to_string(),
                "discord.com".to_string(),
                "discord.media".to_string(),
            ],
            ipset_exclude: vec![
                "zeta.example.com".to_string(),
                "alpha.example.com".to_string(),
            ],
        };
        let built = build_mix(
            &manifest.strategies,
            &selection("flowseal-alt9", "flowseal-alt12", "flowseal-general"),
            &custom_domains,
            &options(true, false),
        )
        .unwrap();
        let discord_file = built
            .generated_files
            .iter()
            .find(|file| file.file_name == DISCORD_FILE)
            .unwrap();
        assert_eq!(discord_file.contents, "discord.com\ndiscord.media\n");
        let ipset_file = built
            .generated_files
            .iter()
            .find(|file| file.file_name == IPSET_EXCLUDE_FILE)
            .unwrap();
        assert_eq!(ipset_file.contents, "alpha.example.com\nzeta.example.com\n");
        assert!(!discord_file.file_name.contains('/'));
        assert!(!discord_file.file_name.contains('\\'));

        for invalid in [
            "bad domain.com",
            "discord.com/path",
            "discord.com\\path",
            "discord\u{0007}.com",
        ] {
            let invalid_domains = MixDomains {
                discord: vec![invalid.to_string()],
                ipset_exclude: Vec::new(),
            };
            let error = build_mix(
                &manifest.strategies,
                &selection("flowseal-alt9", "flowseal-alt12", "flowseal-general"),
                &invalid_domains,
                &options(true, false),
            )
            .unwrap_err();
            assert!(matches!(error, MixError::InvalidDomain { .. }), "{invalid}");
        }
    }
}
