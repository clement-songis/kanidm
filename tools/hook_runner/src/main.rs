#![deny(warnings)]
#![warn(unused_extern_crates)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::panic)]
#![deny(clippy::unreachable)]
#![deny(clippy::await_holding_lock)]
#![deny(clippy::needless_pass_by_value)]
#![deny(clippy::trivially_copy_pass_by_ref)]
#![allow(clippy::expect_used)]

//! Runs local commands when persons and groups change in Kanidm. See
//! book/src/integrations/hooks.md.

use clap::{Parser, Subcommand};
use kanidm_client::{KanidmClient, KanidmClientBuilder};
use kanidm_proto::{
    constants::DEFAULT_CLIENT_CONFIG_PATH,
    scim_v1::client::ScimEntryHookEvent,
    v1::{Entry, OutboundMessage},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::{ExitCode, Stdio},
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, process::Command, runtime, time::sleep};
use tracing::{debug, error, info, warn};
use tracing_subscriber::{fmt, prelude::*, EnvFilter};
use uuid::Uuid;

const DEFAULT_CONFIG_PATH: &str = "/etc/kanidm/hook-runner.toml";
const MAX_RETRY_DELAY: Duration = Duration::from_secs(600);
// Same bound as the server's DYNAMIC_RANGE_MINIMUM_UUID: below it are builtin
// entries, which the server never emits events for either.
const DYNAMIC_RANGE_MINIMUM_UUID: Uuid = Uuid::from_u128(1 << 48);

#[derive(Debug, Parser)]
#[clap(about = "Kanidm Hook Runner")]
struct Opt {
    /// Enable debug logging.
    #[clap(short, long, env = "KANIDM_DEBUG")]
    debug: bool,

    /// Path to the client config file.
    #[clap(short, long, value_parser, default_value_os_t = DEFAULT_CLIENT_CONFIG_PATH.into())]
    client_config: PathBuf,

    /// Path to the hook runner config file.
    #[clap(short = 'C', long, value_parser, default_value_os_t = DEFAULT_CONFIG_PATH.into())]
    config: PathBuf,

    #[clap(subcommand)]
    command: Option<RunnerCommand>,
}

#[derive(Debug, Subcommand)]
enum RunnerCommand {
    /// Process change events until stopped (the default).
    Run,
    /// Run the hooks once for every existing person and group with the
    /// `present` event, then exit.
    Sync,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    token: Option<String>,
    token_file: Option<PathBuf>,
    /// Seconds between two checks for new events.
    #[serde(default = "default_poll_interval")]
    poll_interval: u64,
    #[serde(default, rename = "hook")]
    hooks: Vec<Hook>,
}

fn default_poll_interval() -> u64 {
    5
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hook {
    name: String,
    /// `<object>_<event>` patterns, either part may be `*`.
    events: Vec<String>,
    command: Vec<String>,
    /// Seconds before the command is killed and counted as failed.
    #[serde(default = "default_hook_timeout")]
    timeout: u64,
}

fn default_hook_timeout() -> u64 {
    60
}

impl Hook {
    fn matches(&self, change: &Change) -> bool {
        self.events.iter().any(|pattern| {
            if pattern == "*" {
                return true;
            }
            let Some((object, event)) = pattern.split_once('_') else {
                return false;
            };
            (object == "*" || object == change.object) && (event == "*" || event == change.event)
        })
    }
}

/// What a hook receives, as JSON on stdin and as KANIDM_HOOK_* variables.
#[derive(Debug, Serialize)]
struct Change {
    /// The queued event, absent for `present` events from `sync`.
    id: Option<Uuid>,
    event: String,
    object: String,
    uuid: Uuid,
    name: String,
    previous_name: Option<String>,
    changed: Vec<String>,
}

impl Change {
    fn from_hook_event(entry: &ScimEntryHookEvent) -> Option<Self> {
        match &entry.message_template {
            OutboundMessage::HookEventV1 {
                event,
                object,
                uuid,
                name,
                previous_name,
                changed,
            } => Some(Change {
                id: Some(entry.header.id),
                event: event.as_str().to_string(),
                object: object.as_str().to_string(),
                uuid: *uuid,
                name: name.clone(),
                previous_name: previous_name.clone(),
                changed: changed.clone(),
            }),
            other => {
                warn!(id = %entry.header.id, kind = other.display_type(), "unexpected message in the hook queue");
                None
            }
        }
    }

    fn present(object: &str, entry: &Entry) -> Option<Self> {
        let first = |attr: &str| entry.attrs.get(attr).and_then(|values| values.first());
        let uuid = first("uuid").and_then(|value| Uuid::parse_str(value).ok())?;
        if uuid < DYNAMIC_RANGE_MINIMUM_UUID {
            return None;
        }
        Some(Change {
            id: None,
            event: "present".to_string(),
            object: object.to_string(),
            uuid,
            name: first("name").cloned().unwrap_or_default(),
            previous_name: None,
            changed: Vec::new(),
        })
    }
}

async fn run_hook(hook: &Hook, change: &Change) -> Result<(), String> {
    let (program, args) = hook
        .command
        .split_first()
        .ok_or_else(|| "empty command".to_string())?;
    let input = serde_json::to_vec(change).map_err(|err| err.to_string())?;

    let mut child = Command::new(program)
        .args(args)
        .env("KANIDM_HOOK_EVENT", &change.event)
        .env("KANIDM_HOOK_OBJECT", &change.object)
        .env("KANIDM_HOOK_UUID", change.uuid.to_string())
        .env("KANIDM_HOOK_NAME", &change.name)
        .env(
            "KANIDM_HOOK_PREVIOUS_NAME",
            change.previous_name.as_deref().unwrap_or_default(),
        )
        .env("KANIDM_HOOK_CHANGED", change.changed.join(","))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| format!("cannot start {program}: {err}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        // A hook may exit without reading its input: that is not a failure.
        let _ = stdin.write_all(&input).await;
    }

    let output = tokio::time::timeout(Duration::from_secs(hook.timeout), child.wait_with_output())
        .await
        .map_err(|_| format!("timed out after {}s", hook.timeout))?
        .map_err(|err| err.to_string())?;

    for line in String::from_utf8_lossy(&output.stdout).lines() {
        info!(hook = %hook.name, "{line}");
    }
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        warn!(hook = %hook.name, "{line}");
    }

    if output.status.success() {
        Ok(())
    } else {
        Err(format!("exited with {}", output.status))
    }
}

/// Runs every matching hook in order, stopping at the first failure.
async fn process_change(config: &Config, change: &Change) -> bool {
    for hook in config.hooks.iter().filter(|hook| hook.matches(change)) {
        debug!(hook = %hook.name, event = %change.event, object = %change.object, name = %change.name, "running hook");
        if let Err(err) = run_hook(hook, change).await {
            error!(hook = %hook.name, event = %change.event, object = %change.object, name = %change.name, %err, "hook failed");
            return false;
        }
    }
    true
}

async fn run(config: &Config, client: &KanidmClient) {
    let poll_interval = Duration::from_secs(config.poll_interval);
    // Failed events, keyed by event id: attempt count and earliest next attempt.
    let mut retries: BTreeMap<Uuid, (u32, Instant)> = BTreeMap::new();

    loop {
        match client.idm_hook_event_list_ready().await {
            Ok(list) => {
                let mut entries = list.resources;
                // Events of one transaction share a timestamp: keep a creation
                // before the updates it triggered.
                entries.sort_by_key(|entry| {
                    let kind = match &entry.message_template {
                        OutboundMessage::HookEventV1 { event, .. } => Some(*event),
                        _ => None,
                    };
                    (entry.send_after.date_time, kind)
                });

                // Objects with an earlier event still pending: later events for
                // them wait, so hooks always see changes in order.
                let mut blocked: BTreeSet<Uuid> = BTreeSet::new();
                for change in entries.iter().filter_map(Change::from_hook_event) {
                    let Some(id) = change.id else { continue };
                    if blocked.contains(&change.uuid) {
                        continue;
                    }
                    if retries
                        .get(&id)
                        .is_some_and(|(_, next)| Instant::now() < *next)
                    {
                        blocked.insert(change.uuid);
                        continue;
                    }

                    let done = process_change(config, &change).await
                        && client
                            .idm_hook_event_mark_done(id)
                            .await
                            .inspect_err(|err| error!(?err, %id, "cannot mark hook event as done"))
                            .is_ok();
                    if done {
                        retries.remove(&id);
                    } else {
                        // Hooks run again on retry, so they must be idempotent.
                        let attempts = retries.get(&id).map_or(1, |(attempts, _)| attempts + 1);
                        let delay = poll_interval
                            .saturating_mul(2u32.saturating_pow(attempts))
                            .min(MAX_RETRY_DELAY);
                        warn!(%id, attempts, retry_in = delay.as_secs(), "will retry");
                        retries.insert(id, (attempts, Instant::now() + delay));
                        blocked.insert(change.uuid);
                    }
                }
            }
            Err(err) => error!(?err, "cannot list hook events"),
        }
        sleep(poll_interval).await;
    }
}

async fn sync(config: &Config, client: &KanidmClient) -> ExitCode {
    let persons = client.idm_person_account_list().await;
    let groups = client.idm_group_list().await;
    let (persons, groups) = match (persons, groups) {
        (Ok(persons), Ok(groups)) => (persons, groups),
        (Err(err), _) | (_, Err(err)) => {
            error!(?err, "cannot list persons and groups");
            return ExitCode::FAILURE;
        }
    };

    let mut failures = 0;
    for (object, entries) in [("person", &persons), ("group", &groups)] {
        for change in entries
            .iter()
            .filter_map(|entry| Change::present(object, entry))
        {
            if !process_change(config, &change).await {
                failures += 1;
            }
        }
    }

    if failures == 0 {
        info!("sync complete");
        ExitCode::SUCCESS
    } else {
        error!(failures, "sync finished with failed hooks");
        ExitCode::FAILURE
    }
}

fn load_config(path: &Path) -> Result<Config, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    toml::from_str(&contents).map_err(|err| format!("cannot parse {}: {err}", path.display()))
}

fn load_token(config: &Config) -> Result<String, String> {
    match (&config.token, &config.token_file) {
        (Some(token), None) => Ok(token.clone()),
        (None, Some(path)) => std::fs::read_to_string(path)
            .map(|token| token.trim().to_string())
            .map_err(|err| format!("cannot read {}: {err}", path.display())),
        _ => Err("set exactly one of token and token_file".to_string()),
    }
}

async fn driver_main(opt: Opt) -> ExitCode {
    let config = match load_config(&opt.config) {
        Ok(config) => config,
        Err(err) => {
            error!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let token = match load_token(&config) {
        Ok(token) => token,
        Err(err) => {
            error!("{err}");
            return ExitCode::FAILURE;
        }
    };

    let client = match KanidmClientBuilder::new()
        .read_options_from_optional_config(&opt.client_config)
        .and_then(|builder| builder.build())
    {
        Ok(client) => client,
        Err(err) => {
            error!(?err, "cannot build the Kanidm client");
            return ExitCode::FAILURE;
        }
    };
    client.set_token(token).await;

    match opt.command {
        Some(RunnerCommand::Sync) => sync(&config, &client).await,
        Some(RunnerCommand::Run) | None => {
            info!(hooks = config.hooks.len(), "processing hook events");
            run(&config, &client).await;
            ExitCode::SUCCESS
        }
    }
}

fn main() -> ExitCode {
    let opt = Opt::parse();

    let filter_layer = if opt.debug {
        EnvFilter::new("kanidm_client=debug,kanidm_hook_runner=debug")
    } else {
        EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("kanidm_client=warn,kanidm_hook_runner=info"))
    };
    tracing_subscriber::registry()
        .with(filter_layer)
        .with(fmt::layer().with_writer(std::io::stderr))
        .init();

    let rt = runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Failed to initialise tokio runtime!");

    rt.block_on(driver_main(opt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(object: &str, event: &str) -> Change {
        Change {
            id: None,
            event: event.to_string(),
            object: object.to_string(),
            uuid: Uuid::new_v4(),
            name: "someone".to_string(),
            previous_name: None,
            changed: Vec::new(),
        }
    }

    fn hook(events: &[&str], command: &[&str]) -> Hook {
        Hook {
            name: "test".to_string(),
            events: events.iter().map(|event| event.to_string()).collect(),
            command: command.iter().map(|arg| arg.to_string()).collect(),
            timeout: 5,
        }
    }

    #[test]
    fn test_hook_patterns() {
        let person_created = change("person", "created");
        assert!(hook(&["person_created"], &[]).matches(&person_created));
        assert!(hook(&["person_*"], &[]).matches(&person_created));
        assert!(hook(&["*_created"], &[]).matches(&person_created));
        assert!(hook(&["*"], &[]).matches(&person_created));
        assert!(hook(&["group_deleted", "person_created"], &[]).matches(&person_created));
        assert!(!hook(&["group_created"], &[]).matches(&person_created));
        assert!(!hook(&["person_deleted"], &[]).matches(&person_created));
        assert!(!hook(&["person"], &[]).matches(&person_created));
    }

    #[test]
    fn test_config_parse() {
        let config: Config = toml::from_str(
            r#"
            token_file = "/run/secrets/token"
            [[hook]]
            name = "homes"
            events = ["person_created", "person_present"]
            command = ["/bin/true"]
            "#,
        )
        .expect("parse");
        assert_eq!(config.poll_interval, 5);
        assert_eq!(config.hooks[0].timeout, 60);

        let both: Config = toml::from_str("token = \"a\"\ntoken_file = \"/b\"").expect("parse");
        assert!(load_token(&both).is_err());
    }

    #[tokio::test]
    async fn test_run_hook_env_and_stdin() {
        let mut input = change("person", "updated");
        input.previous_name = Some("before".to_string());
        input.changed = vec!["name".to_string(), "mail".to_string()];
        let check = hook(
            &["*"],
            &[
                "sh",
                "-c",
                r#"test "$KANIDM_HOOK_EVENT" = updated && test "$KANIDM_HOOK_PREVIOUS_NAME" = before && test "$KANIDM_HOOK_CHANGED" = name,mail && grep -q '"object":"person"'"#,
            ],
        );
        assert_eq!(run_hook(&check, &input).await, Ok(()));

        assert!(run_hook(&hook(&["*"], &["false"]), &input).await.is_err());

        let mut slow = hook(&["*"], &["sleep", "5"]);
        slow.timeout = 1;
        assert!(run_hook(&slow, &input).await.is_err());
    }
}
