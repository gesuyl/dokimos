# Dokimos golden determinism knobs.
#
# Sourced by re.dokimos.config's postinst as root at golden first boot. Each
# PREF_SET writes through cfprefsd as the `mobile` user (dokimos-pref drops
# privileges), which is what the OS actually reads — a raw plist edit is
# ignored. Add a knob by appending a line. Sources for the keys are the vphone
# guest research notes (setup_assistant_skip, lock_screen_idle_timer).
#
#   PREF_SET <domain> key:type:value ...   # type: bool|int|float|string

# A [ok] Skip Setup Assistant on a fresh golden. SetupVersion must be >= the
#   build's BYBuddyIOSCurrentVersion (11 on 26.4/27.0) or the post-update flow
#   runs instead. SpringBoard decides once at start; the postinst resprings.
PREF_SET com.apple.purplebuddy \
  SetupDone:bool:1 SetupFinishedAllSteps:bool:1 SetupVersion:int:11

# B [ok] Less motion / compositing churn so the accessibility tree settles sooner.
#   Both keys are correct; earlier ReduceTransparency "failure" was a raw-write
#   artifact (cfprefsd ignored it).
PREF_SET com.apple.Accessibility \
  ReduceMotionEnabled:bool:1 ReduceTransparencyEnabled:bool:1

# E [ok] Deterministic typing: no autocorrect, no prediction.
PREF_SET com.apple.keyboard.preferences \
  KeyboardAutocorrection:bool:0 KeyboardPrediction:bool:0

# C [ok] Keep the Lock Screen lit. The Lock Screen ignores Auto-Lock and dims at
#   6 s; SpringBoard reads SBMinimumLockscreenIdleTime once at start and uses it
#   instead. The unlocked Auto-Lock value is profiled-only (needs an entitlement
#   we don't hold), so the device is also unlocked at startup by the drive layer.
PREF_SET com.apple.springboard SBMinimumLockscreenIdleTime:int:2147483647

# D OTA prompts are blocked in postinst by disabling the three software-update
#   launch daemons (com.apple.mobile.softwareupdated, com.apple.softwareupdateservicesd,
#   com.apple.OTATaskingAgent) via `launchctl disable` — durable in the data-volume
#   override DB. Siri/analytics need a restrictions profile (com.apple.applicationaccess
#   allowAssistant / allowDiagnosticSubmission); TCC is per-app, so pre-granting
#   belongs in the run pipeline after install.
#
# F Background noise: a launchd service-trim profile (see the vphone
#   service_trimming note) — vphoned's `trimmed` disables ~135 jobs. Not applied
#   here yet; needs a curated pick of our own.
