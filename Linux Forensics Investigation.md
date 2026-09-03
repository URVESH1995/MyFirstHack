============================================================
 LINUX FORENSICS INVESTIGATION
============================================================

Investigator:    [Your Name]
Date:            [Today's Date]
System examined: [e.g. your practice VM / WSL environment]
Scenario:        Suspected compromise (staged practice scenario)
Method:          Live + historical examination; suspicious files
                 examined without execution


------------------------------------------------------------
 1. SUMMARY
------------------------------------------------------------

[Three or four sentences: the headline finding. Was the system
 compromised? How, when, what did the attacker do, are they
 persisting? Example: "Evidence indicates compromise at [time]
 via [method]. The actor dropped a file in /tmp, created
 persistence, and ... Confidence: medium (staged scenario)."]


------------------------------------------------------------
 2. INVESTIGATOR'S CHECKLIST FINDINGS
------------------------------------------------------------

PROCESSES (what's running that shouldn't be):
  [findings, or "nothing suspicious / what I'd look for"]

NETWORK CONNECTIONS (what it's talking to):
  [listening ports, connections, or what would concern you]

LOGS (the history / timeline):
  [auth log findings: logins, failed attempts, sudo, account
   creation — or the break-in signature you'd look for]

ACCOUNTS (who exists / who can sudo):
  [user accounts reviewed, sudo group membership, anything
   unexpected]

SCHEDULED TASKS (persistence):
  [cron jobs reviewed — user and system — and what a rogue
   one would indicate]

FILES (suspicious files):
  [the file in /tmp: type, properties, contents (examined,
   not run); recently-modified files found]


------------------------------------------------------------
 3. TIMELINE OF EVENTS
------------------------------------------------------------

  [Time]  -  [what happened]
  [Time]  -  [what happened]
  [Time]  -  [what happened]

  [The findings arranged in time order, telling the story of
   the intrusion. Timestamps are the thread.]


------------------------------------------------------------
 4. VERDICT AND CONFIDENCE
------------------------------------------------------------

Verdict:     [COMPROMISED / NOT COMPROMISED / INCONCLUSIVE]
Confidence:  [HIGH / MEDIUM / LOW]

Evidence-based reasoning:
  [Name the specific findings supporting the verdict. Be
   honest about confidence and about the limits of a staged
   scenario.]


------------------------------------------------------------
 5. HOW THE ATTACKER GOT IN AND STAYED
------------------------------------------------------------

Entry:        [how access was gained, or how it would appear]
Actions:      [what the attacker did]
Persistence:  [how they maintained access — accounts, cron]


------------------------------------------------------------
 6. RECOMMENDATIONS
------------------------------------------------------------

  [ ] [e.g. Remove the dropped file and any persistence found]
  [ ] [e.g. Remove rogue accounts; reset compromised credentials]
  [ ] [e.g. Find and remove ALL persistence (miss one, they
          return)]
  [ ] [e.g. Apply hardening (Day 64) to prevent recurrence:
          updates, least privilege, SSH keys, monitoring]
  [ ] [e.g. Preserve evidence; escalate per incident process]


------------------------------------------------------------
 7. SCOPE AND LIMITATIONS
------------------------------------------------------------

  [Honest note: this was a staged practice scenario. What it
   demonstrated, and what a real investigation would add.]


============================================================
 END OF INVESTIGATION
============================================================
