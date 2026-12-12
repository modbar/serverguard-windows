# Device command tracking — short design

**Why:** when IT sends a command to a computer (restart, message, gpupdate, Defender scan...), they need to see that the
agent on that computer received it and that it actually ran, without waiting minutes or guessing.

**Today:** each command shows Waiting → Sent → OK/Failed, but the result only reaches the server with the *next* report
(~1 minute after it ran), a restart/shutdown usually powers the PC off before that report so it stays "Sent" forever,
and a command whose computer died stays "Sent" with no hint.

**Decided**
- A message counts as done when it is on the user's screen (msg.exe succeeded). No "user read it" confirmation.
- Stages: Waiting (queued) → Received (agent picked it up, with time) → Done / Failed (with time and output).
  Received with no result after 20 minutes → "No reply" (longest command, Defender update, may take 15 minutes).
- The agent sends each result straight away to a new endpoint `POST /api/agent/results` (same per-agent secret as the
  report). If that fails (old server, network), the result goes with the next report as before. Restart/shutdown use a
  60-second delay, so the result arrives before the PC goes down.
- Server stores when each command was delivered; a result is kept once (the first one wins).
- Web: the command list in the device window shows the stage with times, refreshes every 3 s while a command is in
  flight, and pops a notice when a command finishes. The device list gets a "Last command" column.
- Old agents keep working; their confirmation simply arrives with the next report, as now.

**Approaches considered:** (1) instant result push from the agent — picked: small, works with the existing poll loop;
(2) a persistent push channel (SignalR/WebSocket) to the agent for instant delivery too — much bigger and more fragile
for 200+ PCs behind ZeroTier; delivery within the 60 s report interval is acceptable.

**Not in scope:** user acknowledgement of messages; faster delivery than the report interval.
