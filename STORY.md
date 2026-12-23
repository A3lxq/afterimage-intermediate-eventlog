# Case File 3: Event Horizon

This one starts with a question from the client's own IT lead,
half-embarrassed to be asking it: "our backup service account's
password hasn't changed in four years. Should we be worried?"

Latchkey's analyst doesn't answer that question with an opinion. She
answers it with the domain controller's own Security event log,
because Windows -- unlike most people -- writes down every single
logon attempt whether it succeeds or not, and it doesn't get tired of
repetition. A brute-force attack against a service account doesn't
look like anything dramatic in the log. It looks like the same event
ID, over and over, a few seconds apart, from an IP address that has
no business being anywhere near a backup account.

What makes this case harder than the first two isn't finding that
pattern -- it's what happens after the sixth or seventh failed
attempt stops being "failed." A compromised service account doesn't
stay in one place. It gets used to open a second door, and the log
of THAT door is the only place that opening gets written down.
Somewhere in the hours after, there's an attempt to make the whole
trail disappear -- which, in its own way, is the loudest event in the
entire file. You can clear a log. You can't erase the fact that you
cleared it.
