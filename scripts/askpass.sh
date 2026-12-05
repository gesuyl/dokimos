#!/bin/sh
# SSH_ASKPASS helper for the guest-transport relay: answers ssh's password
# prompt with $DOKIMOS_SSH_PW. Driven by RelayTunnel with SSH_ASKPASS_REQUIRE=force,
# so ssh uses it even when a TTY is present. OpenSSH only checks the file's
# execute bit (it runs it itself), so no shebang portability concerns.
printf '%s\n' "$DOKIMOS_SSH_PW"
