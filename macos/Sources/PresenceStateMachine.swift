import Foundation

/// What the presence state machine asks the daemon to do. The machine only decides; DeskPresenceDaemon applies.
enum PresenceIntentKind {
    /// Walk-away: lock the screen and sleep the displays. reason = event detail.
    case lock
    /// Walk-back reached unlock range but the phone has not reported unlocked: wake the displays once.
    case wakeOnly
    /// An unlock attempt was started (counted). attempt = attempt number, flag = the password will be typed.
    case unlock
    /// An unlock was refused by policy. detail = denial reason.
    case unlockDenied
    /// Sleep Mode was switched on. reason = source, flag = it was already on.
    case enterSleep
    /// Sleep Mode was switched off. reason = source, flag = it was on, detail = why it stays wake-only (nil: may unlock).
    case exitSleep
    /// Sleep Mode is active but a display is awake again: re-mute and sleep the displays. reason = event detail.
    case enforceSleep
    /// Walk-back was re-armed after a sustained departure while locked. reason = events.log line.
    case rearm
}

struct PresenceIntent {
    let kind: PresenceIntentKind
    let reason: String
    var detail: String? = nil
    var attempt: Int = 0
    var flag: Bool = false
    var trigger: DeskPresenceDaemon.UnlockTrigger = .walkBack

    /// Stable, platform-neutral label used by the shared scenario table (tests/fixtures/presence/scenarios.json).
    var label: String {
        switch kind {
        case .lock: return "lock"
        case .wakeOnly: return "wake_only"
        case .unlock: return "unlock:" + PresenceIntent.triggerLabel(trigger)
        case .unlockDenied: return "unlock_denied:" + (detail ?? "")
        case .enterSleep: return "enter_sleep"
        case .exitSleep:
            if !flag { return "exit_sleep:noop" }
            if let why = detail { return "exit_sleep:wake_only:" + why }
            return "exit_sleep:unlock"
        case .enforceSleep: return "enforce_sleep"
        case .rearm: return "rearm"
        }
    }

    static func triggerLabel(_ trigger: DeskPresenceDaemon.UnlockTrigger) -> String {
        switch trigger {
        case .walkBack: return "walk_back"
        case .sleepExit: return "sleep_exit"
        case .agent: return "agent"
        }
    }
}

/// Read-only OS probes the state machine needs. Evaluated lazily, only when a decision depends on them.
protocol PresenceProbes {
    /// Seconds since the last local keyboard/mouse input.
    func idleSeconds() -> Double
    /// True when every display is off.
    func displaysAsleep() -> Bool
    /// True when an unlock could type the password (Accessibility trust and a Keychain password).
    func hasUnlockCredential() -> Bool
}

/// Walk-away / walk-back / Sleep Mode decisions for the macOS daemon, free of OS calls and wall-clock reads:
/// time comes in as `now`, OS state as `PresenceProbes`, and every side effect goes out as a `PresenceIntent`.
/// windows/DeskPresenceService/PresenceStateMachine.cs is the line-for-line twin; both run the shared table in
/// tests/fixtures/presence/scenarios.json from their --self-test. Not thread-safe: the daemon uses it on bleQueue.
final class PresenceStateMachine {
    // Live phone tracking (verified beacons only).
    var lastSeen: Date? = nil
    var lastRssi: Int = -127
    var emaRssi: Double = -127.0
    var hasRssi: Bool = false
    var flags: UInt8 = 0
    var packets: Int64 = 0
    var prevDocked: Bool = false
    /// Receive time of the last verified phone frame with device_unlocked (0x02) set; never persisted.
    var unlockedSeenAt: Date? = nil

    // Walk-away.
    var wasPresentAtDesk: Bool = false
    var weakSince: Date? = nil

    // Walk-back.
    var lockedWeakSince: Date? = nil
    var strongSince: Date? = nil
    var strongPackets: Int = 0
    var lastCountedUnlockPacket: Int64 = -1
    var lastLockActionAt: Date = .distantPast
    var unlockAttemptsThisLock: Int = 0
    var unlockInFlight: Bool = false
    var nextUnlockRetryAt: Date = .distantPast
    /// Walk-back fired while the phone-unlock requirement was unmet: displays were woken once and the
    /// daemon now waits for the phone to report unlocked before it types the password.
    var awaitingPhoneUnlock: Bool = false

    // Sleep Toggle Mode.
    var sleepModeActive: Bool = false
    var sleepModeFromRemote: Bool = false
    var localOverrideUntilRemoteClear: Bool = false
    var lastRemoteSleepFlag: Bool? = nil

    var docked: Bool { return (flags & DPProtocol.flagWirelessDocked) != 0 }
    var phoneReportsUnlocked: Bool { return (flags & DPProtocol.flagDeviceUnlocked) != 0 }

    func ageSec(_ now: Date) -> Double {
        return lastSeen.map { now.timeIntervalSince($0) } ?? 9999.0
    }

    func phoneInUnlockRange(now: Date, config: DeskConfig) -> Bool {
        return DeskPresenceDaemon.isPhoneInUnlockRange(
            ageSec: ageSec(now),
            hasRssi: hasRssi,
            emaRssi: emaRssi,
            docked: docked,
            unlockRssiDbm: config.unlockRssiDbm,
            deskPresentRssiDbm: config.deskPresentRssiDbm
        )
    }

    func phoneUnlockRequirementMet(now: Date, config: DeskConfig) -> Bool {
        let since = unlockedSeenAt.map { now.timeIntervalSince($0) } ?? Double.infinity
        return DeskPresenceDaemon.isPhoneUnlockRequirementMet(
            requirePhoneUnlocked: config.walkBackRequirePhoneUnlocked,
            phoneReportsUnlocked: phoneReportsUnlocked,
            sinceUnlockedSec: since,
            unlockedWithinSec: config.walkBackPhoneUnlockedWithinSec
        )
    }

    static func automationActive(config: DeskConfig, now: Date) -> Bool {
        return DeskPresenceDaemon.isAutomationActive(
            enabled: config.enabled,
            pausedUntilMs: config.pausedUntilMs,
            nowMs: Int64(now.timeIntervalSince1970 * 1000.0)
        )
    }

    func resetUnlockState() {
        unlockAttemptsThisLock = 0
        unlockInFlight = false
        nextUnlockRetryAt = .distantPast
        lockedWeakSince = nil
        strongSince = nil
        strongPackets = 0
        lastCountedUnlockPacket = -1
        awaitingPhoneUnlock = false
    }

    /// The OS reported the screen as locked or unlocked (any cause: walk-away, Ctrl+Cmd+Q, sleep, unlock).
    func onScreenLockChanged(locked: Bool, now: Date) {
        if locked {
            // Honor the cooldown after a manual lock as well as a walk-away lock.
            if now.timeIntervalSince(lastLockActionAt) > 2.0 {
                lastLockActionAt = now
            }
            resetUnlockState()
        } else {
            resetUnlockState()
            weakSince = nil
        }
    }

    /// Updates phone tracking from one verified beacon. Returns true when the phone was just docked.
    @discardableResult
    func observePacket(now: Date, rssi: Int, flags newFlags: UInt8) -> Bool {
        let prevAge = ageSec(now)
        lastSeen = now
        lastRssi = rssi
        // Reset a stale EMA immediately when the phone returns after an absence (>= 8 s).
        if !hasRssi || prevAge >= 8.0 {
            emaRssi = Double(rssi)
            hasRssi = true
        } else {
            emaRssi = 0.40 * Double(rssi) + 0.60 * emaRssi
        }

        let isDocked = (newFlags & DPProtocol.flagWirelessDocked) != 0
        let justDocked = isDocked && !prevDocked
        prevDocked = isDocked
        flags = newFlags
        packets += 1
        if (newFlags & DPProtocol.flagDeviceUnlocked) != 0 {
            unlockedSeenAt = now
        }
        return justDocked
    }

    /// One verified phone beacon: tracking, remote Sleep Mode flag, desk presence and immediate walk-back.
    func onVerifiedPacket(now: Date, rssi: Int, flags newFlags: UInt8, screenLocked: Bool, systemSuspended: Bool,
                          config: DeskConfig, probes: PresenceProbes, intents: inout [PresenceIntent]) {
        let justDocked = observePacket(now: now, rssi: rssi, flags: newFlags)

        // 1) The Sleep Mode flag is honored at ANY valid RSSI (works from across the room / bed).
        applyRemoteSleepFlag((newFlags & DPProtocol.flagSleepMode) != 0, now: now, config: config, intents: &intents)
        if sleepModeActive { return }

        if docked || emaRssi >= config.deskPresentRssiDbm {
            wasPresentAtDesk = true
        }

        // 2) Immediate walk-back proximity evaluation when locked.
        if screenLocked && config.enabled && !systemSuspended {
            evaluateWalkBack(now: now, isFreshPacket: true, justDocked: justDocked, config: config, probes: probes, intents: &intents)
        }
    }

    func applyRemoteSleepFlag(_ remoteSleep: Bool, now: Date, config: DeskConfig, intents: inout [PresenceIntent]) {
        let prevRemote = lastRemoteSleepFlag
        lastRemoteSleepFlag = remoteSleep

        if !remoteSleep {
            localOverrideUntilRemoteClear = false
            if DeskPresenceDaemon.shouldExitSleepModeOnRemoteClear(sleepModeActive: sleepModeActive, sleepModeFromRemote: sleepModeFromRemote, prevRemote: prevRemote) {
                intents.append(exitSleep(source: "pixel_ble", now: now, config: config))
            }
        } else if !sleepModeActive {
            if !localOverrideUntilRemoteClear || prevRemote == false {
                localOverrideUntilRemoteClear = false
                intents.append(enterSleep(source: "pixel_ble"))
            }
        } else {
            sleepModeFromRemote = true
        }
    }

    func enterSleep(source: String) -> PresenceIntent {
        let alreadyOn = sleepModeActive
        sleepModeActive = true
        sleepModeFromRemote = (source == "pixel_ble")
        localOverrideUntilRemoteClear = false
        weakSince = nil
        resetUnlockState()
        return PresenceIntent(kind: .enterSleep, reason: source, flag: alreadyOn)
    }

    /// Leaves Sleep Mode. Only the phone's own verified beacon may turn "Sleep Mode off" into an unlock, and only
    /// while it is at the desk and unlocked; every other source is wake-only (detail carries the reason).
    func exitSleep(source: String, now: Date, config: DeskConfig) -> PresenceIntent {
        let wasOn = sleepModeActive
        sleepModeActive = false
        sleepModeFromRemote = false
        resetUnlockState()
        // Clearing Sleep Mode that was never on (e.g. a queued "off") must not wake or unlock anything.
        var unlockSkip: String? = nil
        if wasOn {
            unlockSkip = DeskPresenceDaemon.sleepExitUnlockSkipReason(
                source: source,
                autoUnlockOnWake: config.sleepModeAutoUnlockOnWake,
                automationActive: PresenceStateMachine.automationActive(config: config, now: now),
                walkBackWakeEnabled: config.walkBackWakeEnabled,
                phoneInUnlockRange: phoneInUnlockRange(now: now, config: config),
                phoneUnlocked: phoneReportsUnlocked
            )
        }
        return PresenceIntent(kind: .exitSleep, reason: source, detail: unlockSkip, flag: wasOn)
    }

    /// The once-a-second evaluation: Sleep Mode watchdog, walk-away while unlocked, re-arm and walk-back while locked.
    func tick(now: Date, screenLocked: Bool, systemSuspended: Bool, config: DeskConfig, probes: PresenceProbes, intents: inout [PresenceIntent]) {
        if sleepModeActive {
            if !systemSuspended && !probes.displaysAsleep() {
                intents.append(PresenceIntent(kind: .enforceSleep, reason: "display_awake_watchdog"))
            }
            return
        }
        guard config.enabled && !systemSuspended else { return }

        if !screenLocked {
            evaluateWalkAway(now: now, config: config, probes: probes, intents: &intents)
            return
        }

        // Re-arm walk-back wake/unlock only after a sustained departure while locked.
        let age = ageSec(now)
        let isDocked = docked
        let weakNow = !isDocked && hasRssi && emaRssi < config.lockRssiDbm
        if weakNow {
            if lockedWeakSince == nil { lockedWeakSince = now }
        } else {
            lockedWeakSince = nil
        }
        let lockedWeakElapsed = lockedWeakSince.map { now.timeIntervalSince($0) } ?? 0.0
        if (unlockAttemptsThisLock > 0 || awaitingPhoneUnlock) && !unlockInFlight &&
            DeskPresenceDaemon.shouldRearmLockedWake(
                ageSec: age,
                docked: isDocked,
                hasRssi: hasRssi,
                emaRssi: emaRssi,
                lockRssiDbm: config.lockRssiDbm,
                rearmAbsentSec: config.rearmAbsentSec,
                dockedAbsentSec: config.dockedAbsentLockSec,
                rearmWeakHoldSec: config.rearmWeakHoldSec,
                weakHoldElapsedSec: lockedWeakElapsed
            ) {
            unlockAttemptsThisLock = 0
            awaitingPhoneUnlock = false
            nextUnlockRetryAt = .distantPast
            lockedWeakSince = nil
            intents.append(PresenceIntent(kind: .rearm,
                                          reason: String(format: "walk_back_rearmed age=%.0fs ema=%.1f weak_hold=%.0fs", age, emaRssi, lockedWeakElapsed)))
        }
        evaluateWalkBack(now: now, isFreshPacket: false, justDocked: false, config: config, probes: probes, intents: &intents)
    }

    func evaluateWalkAway(now: Date, config: DeskConfig, probes: PresenceProbes, intents: inout [PresenceIntent]) {
        guard config.walkAwayLockEnabled, wasPresentAtDesk else { return }
        if DeskPresenceDaemon.shouldSkipWalkAway(skipWhenDisplaysOff: config.skipWalkAwayWhenDisplaysOff, displaysAsleep: probes.displaysAsleep()) {
            weakSince = nil
            return
        }
        let isDocked = docked
        let age = ageSec(now)
        let idleSec = probes.idleSeconds()

        let absenceThreshold = isDocked
            ? max(config.dockedAbsentLockSec, config.absentLockSec * 3.0)
            : config.absentLockSec

        if age >= absenceThreshold {
            // Never walk-away lock on a BLE packet gap while the user is actively typing/mousing.
            if idleSec < config.localInputGraceSec {
                weakSince = nil
                return
            }
            triggerWalkAwayLock(now: now, reason: String(format: "pixel_absent_%.0fs_docked=%@_idle=%.0fs", age, isDocked ? "true" : "false", idleSec), intents: &intents)
            return
        }

        if isDocked {
            weakSince = nil
            return
        }

        if hasRssi && emaRssi < config.lockRssiDbm {
            if idleSec < config.weakRssiInputGraceSec {
                weakSince = nil
                return
            }
            let since = weakSince ?? now
            weakSince = since
            if now.timeIntervalSince(since) >= config.lockWeakHoldSec {
                triggerWalkAwayLock(now: now, reason: String(format: "pixel_rssi_%.1f_idle=%.0fs", emaRssi, idleSec), intents: &intents)
            }
        } else {
            weakSince = nil
        }
    }

    private func triggerWalkAwayLock(now: Date, reason: String, intents: inout [PresenceIntent]) {
        lastLockActionAt = now
        wasPresentAtDesk = false
        weakSince = nil
        resetUnlockState()
        intents.append(PresenceIntent(kind: .lock, reason: reason))
    }

    func evaluateWalkBack(now: Date, isFreshPacket: Bool, justDocked: Bool, config: DeskConfig, probes: PresenceProbes, intents: inout [PresenceIntent]) {
        guard config.walkBackWakeEnabled else { return }
        guard !unlockInFlight else { return }
        guard unlockAttemptsThisLock < max(1, config.unlockMaxRetries) else { return }
        guard now >= nextUnlockRetryAt else { return }
        guard now.timeIntervalSince(lastLockActionAt) >= config.cooldownSec else { return }

        let canAutoUnlock = config.walkBackAutoUnlockEnabled && probes.hasUnlockCredential()
        if DeskPresenceDaemon.shouldSkipWalkBackWake(canAutoUnlock: canAutoUnlock, displaysAsleep: probes.displaysAsleep()) {
            strongSince = nil
            strongPackets = 0
            return
        }

        let age = ageSec(now)
        let isDocked = docked
        let fresh = DeskPresenceDaemon.unlockFreshPacketSec

        // Instant desk-arrival shortcut: placing the phone on the desk wireless dock wakes & unlocks immediately.
        // While a walk-back waits for the phone to report unlocked, a docked phone keeps qualifying.
        if (justDocked || awaitingPhoneUnlock) && isDocked && age <= fresh && hasRssi && emaRssi >= config.deskPresentRssiDbm {
            walkBackTrigger(reason: String(format: "walk_back_dock_rssi_%.1f", emaRssi), canAutoUnlock: canAutoUnlock, now: now, config: config, probes: probes, intents: &intents)
            return
        }

        if age <= fresh && hasRssi && emaRssi >= config.unlockRssiDbm {
            let since: Date
            if let existing = strongSince {
                since = existing
                if isFreshPacket && packets != lastCountedUnlockPacket {
                    strongPackets += 1
                    lastCountedUnlockPacket = packets
                }
            } else {
                since = now
                strongSince = now
                strongPackets = isFreshPacket ? 1 : 0
                if isFreshPacket { lastCountedUnlockPacket = packets }
            }
            if now.timeIntervalSince(since) >= config.unlockHoldSec && strongPackets >= 2 {
                walkBackTrigger(reason: String(format: "walk_back_wake_rssi_%.1f", emaRssi), canAutoUnlock: canAutoUnlock, now: now, config: config, probes: probes, intents: &intents)
            }
        } else if age > 3.0 || (hasRssi && emaRssi < config.unlockRssiDbm - 3.0) {
            strongSince = nil
            strongPackets = 0
        }
    }

    /// Walk-back reached unlock range. If the password would be typed but the phone has not reported
    /// device_unlocked recently (walk_back_require_phone_unlocked), only wake the displays once and wait:
    /// no unlock attempt is counted, and unlocking the phone at the desk lets the next beacon proceed.
    private func walkBackTrigger(reason: String, canAutoUnlock: Bool, now: Date, config: DeskConfig, probes: PresenceProbes, intents: inout [PresenceIntent]) {
        if canAutoUnlock && !phoneUnlockRequirementMet(now: now, config: config) {
            strongSince = nil
            strongPackets = 0
            if awaitingPhoneUnlock { return }
            awaitingPhoneUnlock = true
            intents.append(PresenceIntent(kind: .wakeOnly, reason: reason))
            return
        }
        if let attempt = tryBeginUnlock(now: now, reason: reason, trigger: .walkBack, config: config, probes: probes) {
            intents.append(attempt)
        }
    }

    /// Single gate for every unlock (walk-back, Sleep Mode exit, agent). Returns nil while an attempt is in
    /// flight, an `.unlockDenied` intent when policy refuses, otherwise counts the attempt and returns an
    /// `.unlock` intent for the daemon to execute.
    func tryBeginUnlock(now: Date, reason: String, trigger: DeskPresenceDaemon.UnlockTrigger, config: DeskConfig, probes: PresenceProbes) -> PresenceIntent? {
        guard !unlockInFlight else { return nil }
        // The phone-unlock requirement guards password entry; a wake-only attempt (no Keychain password,
        // no Accessibility trust or auto-unlock off) does not need it.
        let willEnterPassword = config.walkBackAutoUnlockEnabled && probes.hasUnlockCredential()
        let phoneUnlockOk = !willEnterPassword || phoneUnlockRequirementMet(now: now, config: config)
        if let denied = DeskPresenceDaemon.unlockDenialReason(
            trigger: trigger,
            phoneInUnlockRange: phoneInUnlockRange(now: now, config: config),
            automationActive: PresenceStateMachine.automationActive(config: config, now: now),
            agentAllowUnlock: config.agentAllowUnlock,
            agentUnlockRequiresProximity: config.agentUnlockRequiresProximity,
            phoneUnlockRequirementMet: phoneUnlockOk
        ) {
            return PresenceIntent(kind: .unlockDenied, reason: reason, detail: denied, trigger: trigger)
        }
        unlockInFlight = true
        awaitingPhoneUnlock = false
        unlockAttemptsThisLock += 1
        strongSince = nil
        strongPackets = 0
        return PresenceIntent(kind: .unlock, reason: reason, attempt: unlockAttemptsThisLock, flag: willEnterPassword, trigger: trigger)
    }

    /// An unlock attempt that typed the password finished: unlocked, or retry after unlock_retry_delay_sec.
    func finishUnlockAttempt(now: Date, unlocked: Bool, config: DeskConfig) {
        unlockInFlight = false
        if unlocked {
            unlockAttemptsThisLock = 0
        } else {
            nextUnlockRetryAt = now.addingTimeInterval(config.unlockRetryDelaySec)
        }
    }

    /// No further unlock attempts this lock (wake-only mode, or an error retries cannot fix).
    func giveUpUnlock(config: DeskConfig) {
        unlockInFlight = false
        unlockAttemptsThisLock = config.unlockMaxRetries
    }
}

/// Replays tests/fixtures/presence/scenarios.json against `PresenceStateMachine` with a fixed clock and scripted
/// probes (used by --self-test; Windows runs the same table). Returns the number of scenarios and one message
/// per mismatch.
enum PresenceScenarioRunner {
    final class ScriptedProbes: PresenceProbes {
        var idle: Double = 999.0
        var asleep: Bool = false
        var credential: Bool = true
        func idleSeconds() -> Double { return idle }
        func displaysAsleep() -> Bool { return asleep }
        func hasUnlockCredential() -> Bool { return credential }
    }

    // A fixed start time (2026-12-01T09:00:00Z) well before any paused_until_ms used by the table.
    static let baseTime = Date(timeIntervalSince1970: 1_796_115_600)

    static func applyProbes(_ src: [String: Any], _ probes: ScriptedProbes) {
        if let v = src["idle_sec"] as? Double { probes.idle = v }
        if let v = src["displays_asleep"] as? Bool { probes.asleep = v }
        if let v = src["has_unlock_credential"] as? Bool { probes.credential = v }
    }

    static func run(tableData: Data) -> (scenarios: Int, failures: [String]) {
        var failures: [String] = []
        guard let table = (try? JSONSerialization.jsonObject(with: tableData)) as? [String: Any],
              let defaults = table["defaults"] as? [String: Any],
              let scenarios = table["scenarios"] as? [[String: Any]] else {
            return (0, ["scenarios.json does not parse"])
        }
        let defaultProbes = table["default_probes"] as? [String: Any]

        for sc in scenarios {
            let name = sc["name"] as? String ?? "?"
            var cfgDict = defaults
            if let overrides = sc["config"] as? [String: Any] {
                for (k, v) in overrides { cfgDict[k] = v }
            }
            guard let cfgData = try? JSONSerialization.data(withJSONObject: cfgDict),
                  let config = try? JSONDecoder().decode(DeskConfig.self, from: cfgData) else {
                failures.append("\(name): config does not decode")
                continue
            }

            let sm = PresenceStateMachine()
            let probes = ScriptedProbes()
            if let dp = defaultProbes { applyProbes(dp, probes) }
            var screenLocked = ((sc["initial"] as? [String: Any])?["screen_locked"] as? Bool) ?? false

            let steps = sc["steps"] as? [[String: Any]] ?? []
            for (index, step) in steps.enumerated() {
                let stepNo = index + 1
                let t = step["t"] as? Double ?? 0.0
                let now = baseTime.addingTimeInterval(t)
                applyProbes(step, probes)
                var intents: [PresenceIntent] = []

                if let pkt = step["packet"] as? [String: Any] {
                    let rssi = pkt["rssi"] as? Int ?? -127
                    let flags = UInt8(truncatingIfNeeded: pkt["flags"] as? Int ?? 0)
                    sm.onVerifiedPacket(now: now, rssi: rssi, flags: flags, screenLocked: screenLocked, systemSuspended: false,
                                        config: config, probes: probes, intents: &intents)
                } else if step["tick"] != nil {
                    sm.tick(now: now, screenLocked: screenLocked, systemSuspended: false, config: config, probes: probes, intents: &intents)
                } else if let ls = step["lock_state"] as? [String: Any] {
                    screenLocked = ls["locked"] as? Bool ?? false
                    sm.onScreenLockChanged(locked: screenLocked, now: now)
                } else if let on = step["sleep_on"] as? [String: Any] {
                    intents.append(sm.enterSleep(source: on["source"] as? String ?? ""))
                } else if let off = step["sleep_off"] as? [String: Any] {
                    intents.append(sm.exitSleep(source: off["source"] as? String ?? "", now: now, config: config))
                } else if let req = step["unlock_request"] as? [String: Any] {
                    let trigger: DeskPresenceDaemon.UnlockTrigger
                    switch req["trigger"] as? String ?? "" {
                    case "sleep_exit": trigger = .sleepExit
                    case "agent": trigger = .agent
                    default: trigger = .walkBack
                    }
                    if let started = sm.tryBeginUnlock(now: now, reason: req["reason"] as? String ?? "scenario", trigger: trigger, config: config, probes: probes) {
                        intents.append(started)
                    }
                } else if let result = step["unlock_result"] as? String {
                    switch result {
                    case "unlocked":
                        sm.finishUnlockAttempt(now: now, unlocked: true, config: config)
                        screenLocked = false
                    case "failed":
                        sm.finishUnlockAttempt(now: now, unlocked: false, config: config)
                    default:
                        sm.giveUpUnlock(config: config)
                    }
                } else {
                    failures.append("\(name) step \(stepNo): unknown step")
                    continue
                }

                if let expected = step["expect"] as? [String] {
                    let got = intents.map { $0.label }
                    if expected != got {
                        failures.append("\(name) step \(stepNo) (t=\(t)): expected [\(expected.joined(separator: ", "))] got [\(got.joined(separator: ", "))]")
                    }
                }
                if let state = step["expect_state"] as? [String: Any] {
                    for (key, value) in state {
                        let ok: Bool
                        switch key {
                        case "sleep_mode_active": ok = (value as? Bool) == sm.sleepModeActive
                        case "unlock_attempts": ok = (value as? Int) == sm.unlockAttemptsThisLock
                        case "unlock_in_flight": ok = (value as? Bool) == sm.unlockInFlight
                        case "awaiting_phone_unlock": ok = (value as? Bool) == sm.awaitingPhoneUnlock
                        case "was_present_at_desk": ok = (value as? Bool) == sm.wasPresentAtDesk
                        default: ok = false
                        }
                        if !ok {
                            failures.append("\(name) step \(stepNo) (t=\(t)): \(key) expected \(value)")
                        }
                    }
                }
            }
        }
        return (scenarios.count, failures)
    }
}
