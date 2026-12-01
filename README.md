# sinty-keyd

The Sinty Key service of Sinty OS. A Sinty Key is a USB drive with your
encrypted data, opened with your PIN on any Sinty OS computer. It is the only
process that touches the Key's master key and the TPM.

The login screen asks it which Keys are plugged in and attaches the user's Key
after login. Settings uses it to create, unlock, back up and restore Keys.

## D-Bus

`dev.sinty.Key1` on the system bus, object `/dev/sinty/Key1`. `root` is the
mount point of the Key under `/run/media/` or `/media/`.

| Member | Signature | |
|---|---|---|
| `Present` | property `a(ssss)` | Keys plugged in: device, id, owner, state (`locked`, `copy`, `guest`, `trusted`). |
| `Unlocked` | property `as` | Mount points of the unlocked Keys. |
| `Attach(device, user, pin)` | in `sss`, out `ss` | Mounts the Key for `user` and unlocks it. Login screen and root only. |
| `Inspect(root)` | in `s`, out `sssa(sssxb)` | Id, level, state and the remembered computers. |
| `Create(root, pin)` | in `ss`, out `s` | Returns the recovery code. |
| `Unlock(root, pin)` / `Lock(root)` | | |
| `Remember(root, pin, name)` / `Forget(root, pin, fingerprint)` | | Seal the Key in this computer's TPM, or drop the seal. |
| `ChangePin(root, old, new)` / `Recover(root, code, pin)` | | |
| `SecurityKeys(root)` | in `s`, out `a(ssx)` | FIDO2 security keys registered with the Key: id, name, time added. |
| `AddSecurityKey(root, pin, name, keyPin)` | in `ssss`, out `s` | Registers the plugged-in security key. From then on the Key opens only with PIN, security key and, where remembered, the TPM. `keyPin` is the security key's own PIN, empty if it has none. |
| `RemoveSecurityKey(root, pin, id)` | | Removing the last one turns the Key back into PIN and TPM only. |
| `RecoverWithoutSecurityKeys(root, code, pin)` | | Sets a new PIN with the recovery code and drops every security key. |
| `Backup(root, pin, fd)` / `Restore(fd, code, root, pin)` | | Restore returns the new recovery code. |
| `Devices()` / `Revoke(kind, id)` | | Devices this computer trusts: Keys, screens and phones. |
| `Trust(kind, id, name)` | in `sss` | Adds a screen or phone. System services only. |
| `Revoked(kind, id)` | signal | |
| `Badge` | property `s` | Id of the Key whose session is open on this computer, empty if none. |
| `BadgeAllowed` | property `b` | Whether this computer opens sessions from a Key without a local account. |
| `Badge(device, pin)` | in `ss`, out `ss` | Opens a session from the Key: returns the user (`sinty-badge`) and a one-time ticket for the login. Login screen and root only. |
| `ResumeBadge(pin)` | in `s` | Unlocks the session again after the Key was taken out and plugged back in. |
| `EndBadge()` | | Ends the session, removes the account and unmounts the Key. |
| `SetBadgeAllowed(on)` | in `b` | Administrators only. Stored in `/etc/sinty/key-badge`. |
| `StartupSync(device)` | in `s`, out `sss` | For a startup Key: which side is older (`key`, `computer` or empty), the Key's version and this computer's. Only the same architecture, and only when the newer side keeps the signed release of its version. |
| `UpdateStartupKey(device)` | in `s` | Stages this computer's release into the Key's slots without the network. The Key tries it on its next start and falls back if it does not boot. |
| `UpdateFromStartupKey(device)` | in `s` | Administrators only. Stages the Key's release on this computer like an update from the network; it is tried on the next restart. |
| `RescueTargets()` | out `a(sstsbb)` | When this computer runs from a Key: its internal drives that hold a Sinty installation. |
| `Rescue(device)` | in `s`, out `s` | Administrators only. Starts the recovery service on that drive and returns its socket, which only the caller can open. Copied files go to `~/Rescued`. |
| `EndRescue()` | | Stops the rescue and unmounts the computer's drive. |
| `MoveHome(root, user, direction)` | in `sss` | Copies a home between this computer and an open Key (`to-key` or `from-key`), then checks every file against the original. Files are encrypted again with the keys of the side they land on. An interrupted copy picks up where it stopped. `user` is empty for the caller; only root (the setup assistant) names another account. Progress comes as `Progress(root, percent)`. |
| `MoveHomeState(root, user, direction)` | in `sss`, out `s` | `copying` when a copy was interrupted, `verified` when it is complete and checked, empty otherwise. |
| `FinishMove(root, user, direction, remove)` | in `sssb` | After a checked copy: with `remove`, checks it once more and deletes the original; without, keeps both. |
| `BadgeKeyRemoved` / `BadgeKeyReturned` | signal | The session's Key was taken out, or is back. Without it the session ends after two minutes. |
| `IdentityKey()` | out `ayb` | The caller's device key for Sinty sign-ins, made on first use: its P-256 public point, x then y, and whether it lives in the TPM. Without a TPM the key is a file only root reads. |
| `IdentitySign(message)` | in `ay`, out `ay` | Signs a sinty-identity message with the caller's key, r then s. Polls and refusals are signed at once; allowing a sign-in, trusting a device or revoking one first asks the person for their PIN through polkit (`dev.sinty.key.identity-confirm`), every time. Other messages are refused. |
| `ForgetIdentityKey()` | | Deletes the caller's device key. |

Errors are `dev.sinty.Key1.Error.` followed by `WrongPin`, `WrongCode`,
`Copy`, `ShortPin`, `Exists`, `NotAKey`, `NotRemembered`, `Tampered`,
`NotAllowed`, `NoTpm`, `NotABackup`, `Damaged`, `Unknown`,
`SecurityKeyRequired`, `UnknownSecurityKey`, `SecurityKeyExists`,
`TooManySecurityKeys`, `NoSecurityKey`, `NotTouched`, `SecurityKeyPinRequired`,
`WrongSecurityKeyPin`, `SecurityKeyPinBlocked`, `SecurityKeyUnsupported`,
`Disabled`, `Unverified`, `Busy`, `NotConfirmed`, `NoIdentityKey`,
`LockedOut` or `Failed`.

A security key must support the CTAP2 `hmac-secret` extension. Its secret
joins the PIN and the Key's own secret in the derivation of the master key,
and masks what the TPM seals. The recovery code opens the Key without one.

A session from a Key runs as the transient account `sinty-badge` (uid 61000).
The Key's home is mounted on `/run/sinty-badge/home` through an idmapped mount,
so files keep the Key's own owner on disk. The computer opens one only when it
boots a verified system: a `sing.roothash=` on the command line, kernel lockdown
on and the root on a verity device.

## Building

```sh
make
make test
make check
make install DESTDIR=...
```

Written in [Foundation](https://lang.foundation). Requires the Foundation SDK
and Linux.
