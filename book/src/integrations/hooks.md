# Hooks

Kanidm can run local commands when a person or group changes: create a home directory when a
person is created, give access to a service when they join a group, archive data when they are
deleted. The server records each change in a queue, and `kanidm-hook-runner`, a separate
service, runs the matching commands and acknowledges the change.

Commands never run inside `kanidmd`: the runner can have the privileges the hooks need (creating
directories, managing other services) while the directory server stays confined, and nobody who
can administer Kanidm can make the host execute arbitrary commands.

## Events

| Event     | When                                                                                 |
| --------- | ------------------------------------------------------------------------------------ |
| `created` | The object was created, or restored from the recycle bin.                            |
| `updated` | A watched attribute changed (see below). Logins and credential changes do not count. |
| `deleted` | The object was deleted (moved to the recycle bin).                                   |
| `present` | Only from `kanidm-hook-runner sync`: the object exists.                              |

Objects are `person` and `group`. Builtin groups and service accounts produce no events.

Watched attributes are `name`, `displayname`, `mail`, `class`, `gidnumber`, `loginshell`,
`memberof`, `account_expire`, `account_valid_from` and `ssh_publickey` for persons, and `name`,
`description`, `mail`, `class`, `gidnumber` and `member` for groups. Joining a group produces an
`updated` event on the group (`member`) and on the person (`memberof`).

Events are kept for 7 days. If the runner is down for longer, run a sync.

## The runner account

The runner authenticates with a read-write API token of a service account in
`idm_hook_runners`. That group may list persons and groups (class, uuid and name only), read
the queue and mark events as done.

```bash
kanidm service-account create hook_runner "Hook runner" idm_admins
kanidm group add-members idm_hook_runners hook_runner
kanidm service-account api-token generate hook_runner runner --readwrite
```

## Configuration

`kanidm-hook-runner` reads the client config (`/etc/kanidm/config` by default, for the server
URL and CA) and its own config (`/etc/kanidm/hook-runner.toml`, or `--config`):

```toml
token_file = "/run/secrets/hook-runner-token"
# Seconds between two checks for new events.
poll_interval = 5

[[hook]]
name = "homes"
# <object>_<event>; either part may be "*".
events = ["person_created", "person_present", "person_updated"]
command = ["/usr/local/bin/make-home"]
# Seconds before the command is killed and counted as failed.
timeout = 60

[[hook]]
name = "audit"
events = ["*"]
command = ["/usr/local/bin/log-change"]
```

Each command receives the change as JSON on stdin and in environment variables:

| Variable                    | Content                                               |
| --------------------------- | ----------------------------------------------------- |
| `KANIDM_HOOK_EVENT`         | `created`, `updated`, `deleted` or `present`          |
| `KANIDM_HOOK_OBJECT`        | `person` or `group`                                   |
| `KANIDM_HOOK_UUID`          | The object's uuid, stable across renames              |
| `KANIDM_HOOK_NAME`          | The object's current name                             |
| `KANIDM_HOOK_PREVIOUS_NAME` | The former name, when the event renamed the object    |
| `KANIDM_HOOK_CHANGED`       | Comma-separated watched attributes, for `updated`     |

```json
{"id":"…","event":"updated","object":"person","uuid":"…","name":"alicia","previous_name":"alice","changed":["name"]}
```

The hook's standard output and error go to the runner's log.

## Failures and ordering

For each event, matching hooks run in the order they are declared. An event is marked as done
once all of them exit with status 0. Otherwise it is retried later, with a delay doubling from
the poll interval up to 10 minutes, and the following events of the same object wait: a hook
never sees a person's deletion before their creation. Other objects are not held back.

A hook can therefore run more than once for the same event: write hooks so that running them
again is harmless.

## Catching up

```bash
kanidm-hook-runner sync
```

runs the hooks once with a `present` event for every existing person and group, then exits
with a failure status if any hook failed. Use it when deploying the runner, after restoring a
backup, or after it was stopped for more than 7 days. Hooks that should act on existing objects
must therefore also match `present`.

## Replication

Events are recorded on the server where the change was made and replicated like any entry;
replicated changes do not produce new events. Run a single runner for the whole topology.
