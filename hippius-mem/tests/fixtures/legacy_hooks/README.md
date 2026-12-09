Hook scripts exactly as past releases installed them into `.claude/hooks/`,
for the tests of `setup::hooks::upgrade_hooks`. Never edit them: the tests
rely on their bytes matching the hashes in `src/setup/legacy_hooks.rs`.
