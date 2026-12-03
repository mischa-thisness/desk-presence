namespace DeskPresence;

/// <summary>What the presence state machine asks the daemon to do. The machine only decides; Program applies.</summary>
internal enum PresenceIntentKind
{
    /// <summary>Walk-away: lock the workstation and sleep the displays. Reason = event detail.</summary>
    Lock,
    /// <summary>Walk-back reached unlock range but the phone has not reported unlocked: wake the displays once.</summary>
    WakeOnly,
    /// <summary>An unlock attempt was started (counted). Attempt = attempt number, Flag = the password will be entered.</summary>
    Unlock,
    /// <summary>An unlock was refused by policy. Detail = denial reason.</summary>
    UnlockDenied,
    /// <summary>Sleep Mode was switched on. Reason = source, Flag = it was already on.</summary>
    EnterSleep,
    /// <summary>Sleep Mode was switched off. Reason = source, Flag = it was on, Detail = why it stays wake-only (null: may unlock).</summary>
    ExitSleep,
    /// <summary>Sleep Mode is active but a display is awake again: re-mute and sleep the displays. Reason = event detail.</summary>
    EnforceSleep,
    /// <summary>Walk-back was re-armed after a sustained departure while locked. Reason = events.log line.</summary>
    Rearm,
}

internal readonly record struct PresenceIntent(
    PresenceIntentKind Kind,
    string Reason,
    string? Detail = null,
    int Attempt = 0,
    bool Flag = false,
    Program.UnlockTrigger Trigger = Program.UnlockTrigger.WalkBack)
{
    /// <summary>Stable, platform-neutral label used by the shared scenario table (tests/fixtures/presence/scenarios.json).</summary>
    public string Label => Kind switch
    {
        PresenceIntentKind.Lock => "lock",
        PresenceIntentKind.WakeOnly => "wake_only",
        PresenceIntentKind.Unlock => "unlock:" + TriggerLabel(Trigger),
        PresenceIntentKind.UnlockDenied => "unlock_denied:" + Detail,
        PresenceIntentKind.EnterSleep => "enter_sleep",
        PresenceIntentKind.ExitSleep => !Flag ? "exit_sleep:noop" : Detail == null ? "exit_sleep:unlock" : "exit_sleep:wake_only:" + Detail,
        PresenceIntentKind.EnforceSleep => "enforce_sleep",
        PresenceIntentKind.Rearm => "rearm",
        _ => Kind.ToString(),
    };

    public static string TriggerLabel(Program.UnlockTrigger trigger) => trigger switch
    {
        Program.UnlockTrigger.WalkBack => "walk_back",
        Program.UnlockTrigger.SleepExit => "sleep_exit",
        _ => "agent",
    };
}

/// <summary>Read-only OS probes the state machine needs. Evaluated lazily, only when a decision depends on them.</summary>
internal interface IPresenceProbes
{
    /// <summary>Seconds since the last local keyboard/mouse input.</summary>
    double IdleSeconds();
    /// <summary>True when every display is off.</summary>
    bool DisplaysAsleep();
    /// <summary>True when an unlock could enter the password (stored credential and shared secret present).</summary>
    bool HasUnlockCredential();
    /// <summary>
    /// True when this daemon's own session is the session at the physical console and Windows does not report it
    /// unlocked. False while the session sits disconnected behind Fast User Switching (another user's session or the
    /// Switch-user screen is on the console) or is a remote session: nothing at the console belongs to this user then.
    /// Windows-specific; the macOS twin has no equivalent and the shared scenario table leaves it true.
    /// </summary>
    bool SessionIsLockedConsole();
}

/// <summary>
/// Walk-away / walk-back / Sleep Mode decisions for the Windows daemon, free of OS calls and wall-clock reads:
/// time comes in as <c>now</c>, OS state as <see cref="IPresenceProbes"/>, and every side effect goes out as a
/// <see cref="PresenceIntent"/>. macos/Sources/PresenceStateMachine.swift is the line-for-line twin; both run the
/// shared table in tests/fixtures/presence/scenarios.json from their --self-test.
/// Not thread-safe: Program calls it under its Sync lock.
/// </summary>
internal sealed class PresenceStateMachine
{
    // Live phone tracking (verified beacons only).
    public DateTime? LastSeen { get; set; }
    public short LastRssi { get; set; } = -127;
    public double EmaRssi { get; set; } = -127.0;
    public bool HasRssi { get; set; }
    public byte Flags { get; set; }
    public long Packets { get; set; }
    public bool PrevDocked { get; set; }
    /// <summary>Receive time of the last verified phone frame with device_unlocked (0x02) set; never persisted.</summary>
    public DateTime? UnlockedSeenAt { get; set; }

    // Walk-away.
    public bool WasPresentAtDesk { get; set; }
    public DateTime? WeakSince { get; set; }

    // Walk-back.
    public DateTime? LockedWeakSince { get; set; }
    public DateTime? StrongSince { get; set; }
    public int StrongPackets { get; set; }
    public long LastCountedUnlockPacket { get; set; } = -1;
    public DateTime LastLockActionAt { get; set; } = DateTime.MinValue;
    public int UnlockAttemptsThisLock { get; set; }
    public bool UnlockInFlight { get; set; }
    public DateTime NextUnlockRetryAt { get; set; } = DateTime.MinValue;
    /// <summary>
    /// Walk-back fired while the phone-unlock requirement was unmet: displays were woken once and the
    /// daemon now waits for the phone to report unlocked before it enters the password.
    /// </summary>
    public bool AwaitingPhoneUnlock { get; set; }

    // Sleep Toggle Mode.
    public bool SleepModeActive { get; set; }
    public bool SleepModeFromRemote { get; set; }
    public bool LocalOverrideUntilRemoteClear { get; set; }
    public bool? LastRemoteSleepFlag { get; set; }

    public bool Docked => (Flags & DPProtocol.FlagWirelessDocked) != 0;
    public bool PhoneReportsUnlocked => (Flags & DPProtocol.FlagDeviceUnlocked) != 0;

    public double AgeSec(DateTime now) => LastSeen.HasValue ? (now - LastSeen.Value).TotalSeconds : 9999.0;

    public bool PhoneInUnlockRange(DateTime now, DeskConfig cfg)
        => Program.IsPhoneInUnlockRange(AgeSec(now), HasRssi, EmaRssi, Docked, cfg.UnlockRssiDbm, cfg.DeskPresentRssiDbm);

    public bool PhoneUnlockRequirementMet(DateTime now, DeskConfig cfg)
    {
        double since = UnlockedSeenAt.HasValue ? (now - UnlockedSeenAt.Value).TotalSeconds : double.PositiveInfinity;
        return Program.IsPhoneUnlockRequirementMet(cfg.WalkBackRequirePhoneUnlocked, PhoneReportsUnlocked, since, cfg.WalkBackPhoneUnlockedWithinSec);
    }

    public static bool AutomationActive(DeskConfig cfg, DateTime now)
        => Program.IsAutomationActive(cfg.Enabled, cfg.PausedUntilMs, new DateTimeOffset(DateTime.SpecifyKind(now, DateTimeKind.Utc)).ToUnixTimeMilliseconds());

    public void ResetUnlockState()
    {
        UnlockAttemptsThisLock = 0;
        UnlockInFlight = false;
        NextUnlockRetryAt = DateTime.MinValue;
        LockedWeakSince = null;
        StrongSince = null;
        StrongPackets = 0;
        LastCountedUnlockPacket = -1;
        AwaitingPhoneUnlock = false;
    }

    /// <summary>The OS reported the session as locked or unlocked (any cause: walk-away, Win+L, sleep, unlock).</summary>
    public void OnScreenLockChanged(bool locked, DateTime now)
    {
        if (locked)
        {
            // Honor the cooldown after a manual lock as well as a walk-away lock.
            if ((now - LastLockActionAt).TotalSeconds > 2.0) LastLockActionAt = now;
            ResetUnlockState();
        }
        else
        {
            ResetUnlockState();
            WeakSince = null;
        }
    }

    /// <summary>Updates phone tracking from one verified beacon. Returns true when the phone was just docked.</summary>
    public bool ObservePacket(DateTime now, short rssi, byte flags)
    {
        double prevAge = AgeSec(now);
        LastSeen = now;
        LastRssi = rssi;
        // Reset a stale EMA immediately when the phone returns after an absence (>= 8 s).
        if (!HasRssi || prevAge >= 8.0)
        {
            EmaRssi = rssi;
            HasRssi = true;
        }
        else
        {
            EmaRssi = 0.40 * rssi + 0.60 * EmaRssi;
        }

        bool docked = (flags & DPProtocol.FlagWirelessDocked) != 0;
        bool justDocked = docked && !PrevDocked;
        PrevDocked = docked;
        Flags = flags;
        Packets++;
        if ((flags & DPProtocol.FlagDeviceUnlocked) != 0) UnlockedSeenAt = now;
        return justDocked;
    }

    /// <summary>One verified phone beacon: tracking, remote Sleep Mode flag, desk presence and immediate walk-back.</summary>
    public void OnVerifiedPacket(DateTime now, short rssi, byte flags, bool screenLocked, bool systemSuspended,
        DeskConfig cfg, IPresenceProbes probes, List<PresenceIntent> intents)
    {
        bool justDocked = ObservePacket(now, rssi, flags);

        // 1) The Sleep Mode flag is honored at ANY valid RSSI (works from across the room / bed).
        ApplyRemoteSleepFlag((flags & DPProtocol.FlagSleepMode) != 0, now, cfg, intents);
        if (SleepModeActive) return;

        if (Docked || EmaRssi >= cfg.DeskPresentRssiDbm) WasPresentAtDesk = true;

        // 2) Immediate walk-back proximity evaluation when locked.
        if (screenLocked && cfg.Enabled && !systemSuspended)
            EvaluateWalkBack(now, isFreshPacket: true, justDocked: justDocked, cfg, probes, intents);
    }

    public void ApplyRemoteSleepFlag(bool remoteSleep, DateTime now, DeskConfig cfg, List<PresenceIntent> intents)
    {
        bool? prevRemote = LastRemoteSleepFlag;
        LastRemoteSleepFlag = remoteSleep;

        if (!remoteSleep)
        {
            LocalOverrideUntilRemoteClear = false;
            if (Program.ShouldExitSleepModeOnRemoteClear(SleepModeActive, SleepModeFromRemote, prevRemote))
                intents.Add(ExitSleep("pixel_ble", now, cfg));
        }
        else if (!SleepModeActive)
        {
            if (!LocalOverrideUntilRemoteClear || prevRemote == false)
            {
                LocalOverrideUntilRemoteClear = false;
                intents.Add(EnterSleep("pixel_ble"));
            }
        }
        else
        {
            SleepModeFromRemote = true;
        }
    }

    public PresenceIntent EnterSleep(string source)
    {
        bool alreadyOn = SleepModeActive;
        SleepModeActive = true;
        SleepModeFromRemote = string.Equals(source, "pixel_ble", StringComparison.Ordinal);
        LocalOverrideUntilRemoteClear = false;
        WeakSince = null;
        ResetUnlockState();
        return new PresenceIntent(PresenceIntentKind.EnterSleep, source, Flag: alreadyOn);
    }

    /// <summary>
    /// Leaves Sleep Mode. Only the phone's own verified beacon may turn "Sleep Mode off" into an unlock, and only
    /// while it is at the desk and unlocked; every other source is wake-only (Detail carries the reason).
    /// </summary>
    public PresenceIntent ExitSleep(string source, DateTime now, DeskConfig cfg)
    {
        bool wasOn = SleepModeActive;
        SleepModeActive = false;
        SleepModeFromRemote = false;
        ResetUnlockState();
        // Clearing Sleep Mode that was never on (e.g. a queued "off") must not wake or unlock anything.
        string? unlockSkip = wasOn
            ? Program.SleepExitUnlockSkipReason(
                source,
                cfg.SleepModeAutoUnlockOnWake,
                AutomationActive(cfg, now),
                cfg.WalkBackWakeEnabled,
                PhoneInUnlockRange(now, cfg),
                PhoneReportsUnlocked)
            : null;
        return new PresenceIntent(PresenceIntentKind.ExitSleep, source, Detail: unlockSkip, Flag: wasOn);
    }

    /// <summary>The once-a-second evaluation: Sleep Mode watchdog, walk-away while unlocked, re-arm and walk-back while locked.</summary>
    public void Tick(DateTime now, bool screenLocked, bool systemSuspended, DeskConfig cfg, IPresenceProbes probes, List<PresenceIntent> intents)
    {
        if (SleepModeActive)
        {
            if (!systemSuspended && !probes.DisplaysAsleep())
                intents.Add(new PresenceIntent(PresenceIntentKind.EnforceSleep, "display_awake_watchdog"));
            return;
        }
        if (!cfg.Enabled || systemSuspended) return;

        if (!screenLocked)
        {
            EvaluateWalkAway(now, cfg, probes, intents);
            return;
        }

        // Re-arm walk-back wake/unlock only after a sustained departure while locked.
        double age = AgeSec(now);
        bool docked = Docked;
        bool weakNow = !docked && HasRssi && EmaRssi < cfg.LockRssiDbm;
        if (weakNow)
            LockedWeakSince ??= now;
        else
            LockedWeakSince = null;

        double lockedWeakElapsed = LockedWeakSince.HasValue ? (now - LockedWeakSince.Value).TotalSeconds : 0.0;
        if ((UnlockAttemptsThisLock > 0 || AwaitingPhoneUnlock) && !UnlockInFlight &&
            Program.ShouldRearmLockedWake(
                age, docked, HasRssi, EmaRssi, cfg.LockRssiDbm,
                cfg.RearmAbsentSec, cfg.DockedAbsentLockSec, cfg.RearmWeakHoldSec, lockedWeakElapsed))
        {
            UnlockAttemptsThisLock = 0;
            AwaitingPhoneUnlock = false;
            NextUnlockRetryAt = DateTime.MinValue;
            LockedWeakSince = null;
            intents.Add(new PresenceIntent(PresenceIntentKind.Rearm,
                $"walk_back_rearmed age={age:F0}s ema={EmaRssi:F1} weak_hold={lockedWeakElapsed:F0}s"));
        }
        EvaluateWalkBack(now, isFreshPacket: false, justDocked: false, cfg, probes, intents);
    }

    public void EvaluateWalkAway(DateTime now, DeskConfig cfg, IPresenceProbes probes, List<PresenceIntent> intents)
    {
        if (!cfg.WalkAwayLockEnabled || !WasPresentAtDesk) return;
        if (Program.ShouldSkipWalkAway(cfg.SkipWalkAwayWhenDisplaysOff, probes.DisplaysAsleep()))
        {
            WeakSince = null;
            return;
        }
        bool docked = Docked;
        double age = AgeSec(now);
        double idleSec = probes.IdleSeconds();

        double absenceThreshold = docked
            ? Math.Max(cfg.DockedAbsentLockSec, cfg.AbsentLockSec * 3.0)
            : cfg.AbsentLockSec;

        if (age >= absenceThreshold)
        {
            // Never walk-away lock on a BLE packet dropout while the user is actively typing/mousing.
            if (idleSec < cfg.LocalInputGraceSec)
            {
                WeakSince = null;
                return;
            }
            TriggerWalkAwayLock(now, $"pixel_absent_{age:F0}s_docked={docked}_idle={idleSec:F0}s", intents);
            return;
        }

        if (docked)
        {
            WeakSince = null;
            return;
        }

        if (HasRssi && EmaRssi < cfg.LockRssiDbm)
        {
            if (idleSec < cfg.WeakRssiInputGraceSec)
            {
                WeakSince = null;
                return;
            }
            WeakSince ??= now;
            if ((now - WeakSince.Value).TotalSeconds >= cfg.LockWeakHoldSec)
                TriggerWalkAwayLock(now, $"pixel_rssi_{EmaRssi:F1}_idle={idleSec:F0}s", intents);
        }
        else
        {
            WeakSince = null;
        }
    }

    private void TriggerWalkAwayLock(DateTime now, string reason, List<PresenceIntent> intents)
    {
        LastLockActionAt = now;
        WasPresentAtDesk = false;
        WeakSince = null;
        ResetUnlockState();
        intents.Add(new PresenceIntent(PresenceIntentKind.Lock, reason));
    }

    public void EvaluateWalkBack(DateTime now, bool isFreshPacket, bool justDocked, DeskConfig cfg, IPresenceProbes probes, List<PresenceIntent> intents)
    {
        if (!cfg.WalkBackWakeEnabled || UnlockInFlight) return;
        if (UnlockAttemptsThisLock >= Math.Max(1, cfg.UnlockMaxRetries)) return;
        if (now < NextUnlockRetryAt) return;
        if ((now - LastLockActionAt).TotalSeconds < cfg.CooldownSec) return;
        // The console shows another session (Fast User Switching) or this is a remote session: neither wake
        // displays nor enter this user's password there.
        if (!probes.SessionIsLockedConsole())
        {
            StrongSince = null;
            StrongPackets = 0;
            return;
        }

        bool canAutoUnlock = cfg.WalkBackAutoUnlockEnabled && probes.HasUnlockCredential();
        if (Program.ShouldSkipWalkBackWake(canAutoUnlock, probes.DisplaysAsleep()))
        {
            StrongSince = null;
            StrongPackets = 0;
            return;
        }

        double age = AgeSec(now);
        bool docked = Docked;

        // Instant desk-arrival shortcut: placing the phone on the desk wireless dock wakes & unlocks immediately.
        // While a walk-back waits for the phone to report unlocked, a docked phone keeps qualifying.
        if ((justDocked || AwaitingPhoneUnlock) && docked && age <= Program.UnlockFreshPacketSec && HasRssi && EmaRssi >= cfg.DeskPresentRssiDbm)
        {
            WalkBackTrigger($"walk_back_dock_rssi_{EmaRssi:F1}", canAutoUnlock, now, cfg, probes, intents);
            return;
        }

        if (age <= Program.UnlockFreshPacketSec && HasRssi && EmaRssi >= cfg.UnlockRssiDbm)
        {
            if (StrongSince == null)
            {
                StrongSince = now;
                StrongPackets = isFreshPacket ? 1 : 0;
                if (isFreshPacket) LastCountedUnlockPacket = Packets;
            }
            else if (isFreshPacket && Packets != LastCountedUnlockPacket)
            {
                StrongPackets++;
                LastCountedUnlockPacket = Packets;
            }

            if ((now - StrongSince.Value).TotalSeconds >= cfg.UnlockHoldSec && StrongPackets >= 2)
                WalkBackTrigger($"walk_back_wake_rssi_{EmaRssi:F1}", canAutoUnlock, now, cfg, probes, intents);
        }
        else if (age > 3.0 || (HasRssi && EmaRssi < cfg.UnlockRssiDbm - 3.0))
        {
            StrongSince = null;
            StrongPackets = 0;
        }
    }

    /// <summary>
    /// Walk-back reached unlock range. If the password would be entered but the phone has not reported
    /// device_unlocked recently (walk_back_require_phone_unlocked), only wake the displays once and wait:
    /// no unlock attempt is counted, and unlocking the phone at the desk lets the next beacon proceed.
    /// </summary>
    private void WalkBackTrigger(string reason, bool canAutoUnlock, DateTime now, DeskConfig cfg, IPresenceProbes probes, List<PresenceIntent> intents)
    {
        if (canAutoUnlock && !PhoneUnlockRequirementMet(now, cfg))
        {
            StrongSince = null;
            StrongPackets = 0;
            if (AwaitingPhoneUnlock) return;
            AwaitingPhoneUnlock = true;
            intents.Add(new PresenceIntent(PresenceIntentKind.WakeOnly, reason));
            return;
        }
        var attempt = TryBeginUnlock(now, reason, Program.UnlockTrigger.WalkBack, cfg, probes);
        if (attempt != null) intents.Add(attempt.Value);
    }

    /// <summary>
    /// Single gate for every unlock (walk-back, Sleep Mode exit, agent). Returns null while an attempt is in
    /// flight, an <see cref="PresenceIntentKind.UnlockDenied"/> intent when policy refuses, otherwise counts the
    /// attempt and returns an <see cref="PresenceIntentKind.Unlock"/> intent for Program to execute.
    /// </summary>
    public PresenceIntent? TryBeginUnlock(DateTime now, string reason, Program.UnlockTrigger trigger, DeskConfig cfg, IPresenceProbes probes)
    {
        if (UnlockInFlight) return null;
        if (!probes.SessionIsLockedConsole())
            return new PresenceIntent(PresenceIntentKind.UnlockDenied, reason, Detail: "session_not_at_console", Trigger: trigger);
        // The phone-unlock requirement guards password entry; a wake-only attempt (no stored credential or
        // auto-unlock off) does not need it.
        bool willEnterPassword = cfg.WalkBackAutoUnlockEnabled && probes.HasUnlockCredential();
        bool phoneUnlockOk = !willEnterPassword || PhoneUnlockRequirementMet(now, cfg);
        string? denied = Program.UnlockDenialReason(trigger, PhoneInUnlockRange(now, cfg), AutomationActive(cfg, now),
            cfg.AgentAllowUnlock, cfg.AgentUnlockRequiresProximity, phoneUnlockOk);
        if (denied != null)
            return new PresenceIntent(PresenceIntentKind.UnlockDenied, reason, Detail: denied, Trigger: trigger);

        UnlockInFlight = true;
        AwaitingPhoneUnlock = false;
        UnlockAttemptsThisLock++;
        StrongSince = null;
        StrongPackets = 0;
        return new PresenceIntent(PresenceIntentKind.Unlock, reason, Attempt: UnlockAttemptsThisLock, Flag: willEnterPassword, Trigger: trigger);
    }

    /// <summary>An unlock attempt that entered the password finished: unlocked, or retry after unlock_retry_delay_sec.</summary>
    public void FinishUnlockAttempt(DateTime now, bool unlocked, DeskConfig cfg)
    {
        UnlockInFlight = false;
        if (unlocked)
            UnlockAttemptsThisLock = 0;
        else
            NextUnlockRetryAt = now.AddSeconds(cfg.UnlockRetryDelaySec);
    }

    /// <summary>No further unlock attempts this lock (wake-only mode, or an error retries cannot fix).</summary>
    public void GiveUpUnlock(DeskConfig cfg)
    {
        UnlockInFlight = false;
        UnlockAttemptsThisLock = cfg.UnlockMaxRetries;
    }
}

/// <summary>
/// Replays tests/fixtures/presence/scenarios.json against <see cref="PresenceStateMachine"/> with a fixed clock and
/// scripted probes (used by --self-test; macOS runs the same table). Returns the number of scenarios and one
/// message per mismatch.
/// </summary>
internal static class PresenceScenarioRunner
{
    private sealed class ScriptedProbes : IPresenceProbes
    {
        public double Idle = 999.0;
        public bool Asleep;
        public bool Credential = true;
        public bool LockedConsole = true;
        public double IdleSeconds() => Idle;
        public bool DisplaysAsleep() => Asleep;
        public bool HasUnlockCredential() => Credential;
        public bool SessionIsLockedConsole() => LockedConsole;
    }

    // A fixed start time well before any paused_until_ms used by the table.
    private static readonly DateTime BaseTime = new(2026, 12, 1, 9, 0, 0, DateTimeKind.Utc);

    public static (int Scenarios, List<string> Failures) Run(string tableJson, Func<string, DeskConfig?> decodeConfig)
    {
        var failures = new List<string>();
        var table = System.Text.Json.Nodes.JsonNode.Parse(tableJson)!.AsObject();
        var defaults = table["defaults"]!.AsObject();
        var defaultProbes = table["default_probes"]?.AsObject();
        var scenarios = table["scenarios"]!.AsArray();

        foreach (var scenarioNode in scenarios)
        {
            var sc = scenarioNode!.AsObject();
            string name = sc["name"]!.GetValue<string>();

            var cfgJson = System.Text.Json.Nodes.JsonNode.Parse(defaults.ToJsonString())!.AsObject();
            if (sc["config"] is System.Text.Json.Nodes.JsonObject overrides)
                foreach (var kv in overrides) cfgJson[kv.Key] = kv.Value?.DeepClone();
            var cfg = decodeConfig(cfgJson.ToJsonString());
            if (cfg == null)
            {
                failures.Add($"{name}: config does not decode");
                continue;
            }

            var sm = new PresenceStateMachine();
            var probes = new ScriptedProbes();
            if (defaultProbes != null) ApplyProbes(defaultProbes, probes);
            bool screenLocked = sc["initial"]?["screen_locked"]?.GetValue<bool>() ?? false;

            int stepNo = 0;
            foreach (var stepNode in sc["steps"]!.AsArray())
            {
                stepNo++;
                var step = stepNode!.AsObject();
                var now = BaseTime.AddSeconds(step["t"]!.GetValue<double>());
                ApplyProbes(step, probes);
                var intents = new List<PresenceIntent>();

                if (step["packet"] is System.Text.Json.Nodes.JsonObject pkt)
                {
                    sm.OnVerifiedPacket(now, (short)pkt["rssi"]!.GetValue<int>(), (byte)pkt["flags"]!.GetValue<int>(),
                        screenLocked, systemSuspended: false, cfg, probes, intents);
                }
                else if (step["tick"] != null)
                {
                    sm.Tick(now, screenLocked, systemSuspended: false, cfg, probes, intents);
                }
                else if (step["lock_state"] is System.Text.Json.Nodes.JsonObject ls)
                {
                    screenLocked = ls["locked"]!.GetValue<bool>();
                    sm.OnScreenLockChanged(screenLocked, now);
                }
                else if (step["sleep_on"] is System.Text.Json.Nodes.JsonObject on)
                {
                    intents.Add(sm.EnterSleep(on["source"]!.GetValue<string>()));
                }
                else if (step["sleep_off"] is System.Text.Json.Nodes.JsonObject off)
                {
                    intents.Add(sm.ExitSleep(off["source"]!.GetValue<string>(), now, cfg));
                }
                else if (step["unlock_request"] is System.Text.Json.Nodes.JsonObject req)
                {
                    var trigger = req["trigger"]!.GetValue<string>() switch
                    {
                        "sleep_exit" => Program.UnlockTrigger.SleepExit,
                        "agent" => Program.UnlockTrigger.Agent,
                        _ => Program.UnlockTrigger.WalkBack,
                    };
                    var started = sm.TryBeginUnlock(now, req["reason"]?.GetValue<string>() ?? "scenario", trigger, cfg, probes);
                    if (started != null) intents.Add(started.Value);
                }
                else if (step["unlock_result"] is System.Text.Json.Nodes.JsonNode res)
                {
                    switch (res.GetValue<string>())
                    {
                        case "unlocked":
                            sm.FinishUnlockAttempt(now, unlocked: true, cfg);
                            screenLocked = false;
                            break;
                        case "failed":
                            sm.FinishUnlockAttempt(now, unlocked: false, cfg);
                            break;
                        default:
                            sm.GiveUpUnlock(cfg);
                            break;
                    }
                }
                else
                {
                    failures.Add($"{name} step {stepNo}: unknown step");
                    continue;
                }

                if (step["expect"] is System.Text.Json.Nodes.JsonArray expected)
                {
                    var want = expected.Select(e => e!.GetValue<string>()).ToList();
                    var got = intents.Select(i => i.Label).ToList();
                    if (!want.SequenceEqual(got))
                        failures.Add($"{name} step {stepNo} (t={step["t"]}): expected [{string.Join(", ", want)}] got [{string.Join(", ", got)}]");
                }
                if (step["expect_state"] is System.Text.Json.Nodes.JsonObject st)
                {
                    foreach (var kv in st)
                    {
                        string actual = kv.Key switch
                        {
                            "sleep_mode_active" => sm.SleepModeActive ? "true" : "false",
                            "unlock_attempts" => sm.UnlockAttemptsThisLock.ToString(System.Globalization.CultureInfo.InvariantCulture),
                            "unlock_in_flight" => sm.UnlockInFlight ? "true" : "false",
                            "awaiting_phone_unlock" => sm.AwaitingPhoneUnlock ? "true" : "false",
                            "was_present_at_desk" => sm.WasPresentAtDesk ? "true" : "false",
                            _ => "<unknown state key>",
                        };
                        string want = kv.Value!.ToJsonString();
                        if (actual != want)
                            failures.Add($"{name} step {stepNo} (t={step["t"]}): {kv.Key} expected {want} got {actual}");
                    }
                }
            }
        }
        return (scenarios.Count, failures);
    }

    private static void ApplyProbes(System.Text.Json.Nodes.JsonObject src, ScriptedProbes probes)
    {
        if (src["idle_sec"] is { } idle) probes.Idle = idle.GetValue<double>();
        if (src["displays_asleep"] is { } asleep) probes.Asleep = asleep.GetValue<bool>();
        if (src["has_unlock_credential"] is { } cred) probes.Credential = cred.GetValue<bool>();
        if (src["session_is_locked_console"] is { } console) probes.LockedConsole = console.GetValue<bool>();
    }
}
