# Dokimos golden determinism knobs.
#
# Sourced by re.dokimos.config's postinst as root at golden first boot. Each
# PREF_MERGE line merges keys into a `mobile`-user preference plist WITHOUT
# clobbering the rest. Add a knob by appending a line. Values verified against
# the pinned build are marked [ok]; version-specific guesses are [verify].
#
#   PREF_MERGE <domain>.plist key:type:value [key:type:value ...]   # type: bool|int|float|string

# A [ok] Let a fresh device boot to Home instead of Setup Assistant.
PREF_MERGE com.apple.purplebuddy.plist \
  SetupDone:bool:1 SetupFinishedAllSteps:bool:1

# B [ok] Less motion so the accessibility tree settles sooner. Verified effective
#   on a fresh clone: UIAccessibilityIsReduceMotionEnabled() -> true.
PREF_MERGE com.apple.Accessibility.plist ReduceMotionEnabled:bool:1
# B1 Reduce Transparency — NOT effective with this key. On a fresh clone with
#   ReduceTransparencyEnabled set, UIAccessibilityIsReduceTransparencyEnabled()
#   still returned false (also after respring), so the key/domain is wrong.
#   Find the real key (or drive it via a profile). [verify]
#   PREF_MERGE com.apple.Accessibility.plist ReduceTransparencyEnabled:bool:1

# E [ok] Deterministic typing: no autocorrect, no prediction.
PREF_MERGE com.apple.keyboard.preferences.plist \
  KeyboardAutocorrection:bool:0 KeyboardPrediction:bool:0

# C keep awake / no auto-lock — BLOCKED. The idle-timer key is absent from the
#   user prefs on this build and is likely supervision-gated
#   (com.apple.shareddeviceconfiguration / a config profile). Options: a profile
#   helper, or have the control plane hold the device awake. [verify]
#
# D alerts / ATT — device-global bits (Siri, analytics, update prompts) have no
#   present keys to derive from -> [verify]. TCC permissions are PER-APP
#   (access(service, client) rows), so pre-granting belongs in the run pipeline
#   after install, NOT in the golden.
#
# F background noise — Siri/analytics/Background-App-Refresh keys are unset on
#   this build; not safely derivable -> [verify].
