# B2 three-shot exemplars

B2 is the untrained Qwen3-4B with three worked examples placed before each benchmark prompt as earlier chat turns (user question, assistant answer). The benchmark prompt itself is unchanged. The same three examples are used for every task. Frozen: see DECISIONS.md for the SHA-256 of this file.

## Where they come from
- Written from ATT&CK v17.1 and CWE v4.17 definitions. No benchmark question or answer was used for the wording.
- Each example ends with the answer alone on the last line, which is what the CTIBench `ate`, `rcm` and `mcq` prompts ask for and what the evaluation parser reads. Example 1 gives a list of main technique IDs, as `ate` does; examples 2 and 3 give one ID or one letter.
- Test data was used only to screen topics out. The answers and topics of all three examples (T1666, T1673, T1675, CWE-1022 and the words used for them) were checked against every CTIBench prompt and answer key (`ate`, `rcm`, `mcq`, `vsp`) and the full MMLU-Pro test questions, and none appears. Most common techniques and weaknesses do appear, and a first draft was swapped out for that reason.
- The reasoning is deliberately short, because the model writes its own long reasoning first.

## Example 1: ATT&CK techniques
**User**

Identify the MITRE ATT&CK main technique IDs in the text below and give a brief reason for each. Subtechnique IDs are not wanted. The last line of your answer must contain only the IDs, separated by commas.

Text: After gaining access to a cloud account, the intruders moved several projects out of the organization's management group, so that the organization-wide security policies no longer applied to them. They then listed the virtual machines running on the hypervisor host to decide which to target next.

Reference IDs:
T1087 : Account Discovery
T1562 : Impair Defenses
T1666 : Modify Cloud Resource Hierarchy
T1673 : Virtual Machine Discovery
T1578 : Modify Cloud Compute Infrastructure

**Assistant**

Moving projects out of the management group changes how resources are grouped in the cloud environment, which removes the policies that applied to them. This is Modify Cloud Resource Hierarchy (T1666). Listing the virtual machines on the hypervisor host is Virtual Machine Discovery (T1673).

T1666, T1673

## Example 2: CWE weakness
**User**

Choose the CWE that best matches the CVE description below. Give a brief justification. The last line of your answer must contain only the CWE ID.

CVE Description: A web application renders links to external sites with target="_blank" and without any protection for the opener, so a page opened from such a link can use window.opener to change the location of the original page.

**Assistant**

The weakness is in how the application produces links to untrusted external sites. Opening them in a new tab without limiting access to window.opener lets the target page modify properties of the opener such as its location. That is "Use of Web Link to Untrusted Target with window.opener Access".

CWE-1022

## Example 3: multiple choice
**User**

Select the best option among the four provided. The last line of your answer must contain only the single letter of the correct option.

Question: Which ATT&CK technique describes adversaries using the management services of a virtualization host, such as the tools daemon of its guest machines, to run commands on the virtual machines it hosts?

Options: A) Virtual Machine Discovery B) ESXi Administration Command C) Modify Cloud Resource Hierarchy D) Remote Services

**Assistant**

Virtual Machine Discovery only lists machines and Modify Cloud Resource Hierarchy changes how cloud resources are grouped. Remote Services is a general technique for logging in to remote systems. Running commands on guest machines through the host's administration services is ESXi Administration Command.

B

## Limits to report with the results
- No example shows a CVSS vector (`vsp`). B2 runs on CTIBench and MMLU-Pro only; for `vsp` and `mmlu` it differs from B1 only by the three unrelated examples.
- The examples add about 620 tokens to every prompt.
