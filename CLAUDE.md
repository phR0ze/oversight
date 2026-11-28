# CLAUDE.md

## General requirements
* this is an open source project meant to be publically visible on Github and thus SHOULD NOT contain
  any PII data such as IP addresses, domain names, user names or addresses or local paths.

## Development
This project uses a NixOS flake for development. It is linux only. Always enter the dev shell first:
```bash
nix develop
```

### Git worktrees
Use the `.worktrees` as the location for all feature branches such that a new worktree Foo would be
`.worktrees/Foo`

### On Change
Whenever a change is made to the code:

#### Restarts
Call out which components will need restarted for the changes to take effect for local dev

#### Rev the versions
Update versions as needed to comply with semantic versioning
