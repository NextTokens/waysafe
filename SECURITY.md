# Security

## A flaw in WaySafe itself

Please report it privately: on the repository's **Security** tab, choose **Report a vulnerability**. Do not open a public issue for it.

Say which version or commit you used, what an attacker needs, what happens, and the smallest example that shows it.

WaySafe reads code that nobody should trust, so these matter most:

- code of a scanned project runs, or a file outside the scanned folder is read or written
- source code, keys or transcripts go somewhere they should not
- a reproduction leaves its container
- another website or computer reaches the control page
- text in a scanned project makes WaySafe confirm or hide a finding
- a visitor of the hosted service sees the data of another one, or gets past its limits

Only the newest version gets fixes.

## A finding that WaySafe made in another project

Report that to the people who maintain the project, in the way they ask for. Check it first: a finding is a candidate, not a proof.

A flaw that was missed, or a report that is wrong, is no security problem of WaySafe. An ordinary issue is right for it.
