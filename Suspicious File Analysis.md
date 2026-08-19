============================================================
 SUSPICIOUS FILE ANALYSIS
============================================================

Analyst:        [Your Name]
Analysis Date:  [Today's Date]
File examined:  [filename, e.g. suspicious.sh]
Method:         Static examination only (file never executed)


------------------------------------------------------------
 1. SUMMARY
------------------------------------------------------------

[Two or three sentences: what the file is and the headline
 verdict. Example: "The file is a bash script that, if run,
 would download and execute a payload from a remote address,
 create a hidden user account, and clear the authentication
 log. Verdict: malicious, high confidence."]


------------------------------------------------------------
 2. FILE IDENTIFICATION
------------------------------------------------------------

Reported type (file command):  [e.g. Bourne-Again shell script,
                                 ASCII text]
Name vs actual type:           [do they match, or is the name
                                 misleading?]


------------------------------------------------------------
 3. FILE PROPERTIES (ls -l)
------------------------------------------------------------

Permissions:    [e.g. -rw-r--r--]
Executable?:    [yes / no — and why that matters]
Owner:          [e.g. your-username]
Size:           [e.g. 180 bytes]
Modified:       [timestamp]


------------------------------------------------------------
 4. CONTENTS AND RED FLAGS
------------------------------------------------------------

Examined by reading (cat / less), never by running.

Red flags found:
  [ ] [e.g. Downloads a file from a remote web address
          (wget http://...) — fetch-a-payload pattern]
  [ ] [e.g. Runs the downloaded file (bash payload.sh) —
          executes untrusted code]
  [ ] [e.g. Creates a user account (useradd hidden_admin) —
          attacker persistence]
  [ ] [e.g. Clears the authentication log — covering tracks]


------------------------------------------------------------
 5. VERDICT AND CONFIDENCE
------------------------------------------------------------

Verdict:     [BENIGN / SUSPICIOUS / MALICIOUS]
Confidence:  [HIGH / MEDIUM / LOW]

Evidence-based reasoning:
  [One paragraph naming the specific behaviours that support
   the verdict. Not "it looks scary" but "malicious because it
   contains X, Y, Z, which together are the pattern of ___."]


------------------------------------------------------------
 6. RECOMMENDATION
------------------------------------------------------------

  [ ] [e.g. Do NOT execute the file under any circumstances]
  [ ] [e.g. Preserve as evidence (remove execute permission,
          keep the file) for further analysis]
  [ ] [e.g. Escalate to incident response / report it]
  [ ] [e.g. Check the system for signs it was already run
          (a hidden_admin account, a cleared auth log)]


============================================================
 END OF ANALYSIS
============================================================
