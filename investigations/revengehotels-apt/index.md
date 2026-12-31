Lab scenario: Reconstruct multi-stage APT attack chain by correlating email, browser, Sysmon logs, and registry artifacts to identify persistence mechanisms and data exfiltration techniques.

Reconstruct multi-stage APT attack chain by correlating email, browser, Sysmon logs, and registry artifacts to identify persistence mechanisms and data exfiltration techniques.

Category:

Endpoint Forensics

Tactics:

Initial Access, Execution, Persistence, Privilege Escalation, Stealth, Defense Impairment, Credential Access, Collection, Command and Control, Exfiltration, Impact

Tools:

CyberChef, dnSpy, DB Browser for SQLite, Windows Event Viewer

https://cyberdefenders.org/blueteam-ctf-challenges/revengehotels-apt/

<u>Initial Access</u>

1. `During the initial compromise, the threat actor distributed a phishing email containing a URL pointing to a malicious JavaScript file disguised as a legitimate document. What is the name of the JavaScript file downloaded from the phishing link?` **`invoice82962.js`**

Given that the scenario tells us that that it happened on an Administrators machine, we check the `C:\Users\Administrator\Desktop\Start Here\Artifacts\PC\Users\Administrator\Downloads` and see the malicious JS file.

1. `The malicious JavaScript payload was hosted on a compromised website to facilitate the initial infection. What is the complete domain name that hosted the malicious JS file?` `hotelx.rf.gd`

Emails for Thunderbird (used in this scenario) are stored in `C:\Users\Administrator\Desktop\Start Here\Artifacts\PC\Users\Administrator\AppData\Roaming\Thunderbird\Profiles` in which we see two profiles. Under one of the profiles we find a file named “inbox” under `gmypkb5k.default-release\Mail\pop.gmail.com`. In searching that file we see that the user received an email from sender `hotelx.rf.gd`

lab 1.png

<u>Execution</u>

1. `The JavaScript file created a PowerShell script to advance the attack chain. What is the full directory path where the PowerShell script was created from the JS file?` `C:\Users\Public\Scripts`

From the Downloads folder we open the JS file in notepad. We see the directory path as a variable. 

lab 2.png

1. `The PowerShell script invoked another PowerShell command to download two additional files onto the device and then executed one of them. What are the names of the downloaded files?` `venumentrada.txt, runpe.txt`

The question is asking about the previous PowerShell script located at `C:\Users\Public\Scripts`. In going to that folder we see the files that were downloaded. 

2025-11-13 08_43_06-Blue team CTF Challenges - RevengeHotels APT Lab _ CyberDefenders — Mozilla Fire.png

1. `The downloaded files included obfuscated content that needed to be converted to reveal their true nature. What is the actual file type of the second downloaded file?` `exe`
2. `The first downloaded file converted the second file to its original format, saved it, and then executed it. What is the name of the executed file that was run after conversion? swchost.exe`

We get both answers 5 and 6 from looking at the image before. We see that it created a file called swchost.exe and that its extension is exe.

<u>Defense Evasion</u>

1. `The initial JavaScript file employed specific technique to evade security controls and prevent detection. What is the MITRE ATT&CK technique ID for the method used by the JavaScript file?` `T1562.001`

The PowerShell `Set-MpPreference -DisableRealtimeMonitoring $true` command explicitly targets <u>**Windows Defender/antivirus settings**</u> to turn off real-time protection (i.e., it disables or modifies a security tool). That behavior is exactly what MITRE describes for *Disable or Modify Tools* (sub-technique **T1562.001**). 
8. `The malicious executable modified multiple security-related registry keys to weaken system defenses. How many registry keys were edited by the malicious executable? 12` 

Q8.png

<u>Command and Control</u>

1. `The malicious executable established communication with a C2 server infrastructure. What is the IP address of the C2 server that the malicious executable contacted?` **3.122.239.15**
    
    lll.png
    
    2222.png
    

<u>Persistence</u>

1. `As part of its persistence strategy, the malware created a copy of itself in a different location. What is the full path where the malware copied itself?`  

`C:\Users\Administrator\AppData\Roaming\host\swchost.exe`
You must look at **Sysmon Event ID 11 (FileCreate)** or **Event ID 15 (FileCreateStreamHash)** — these are the Sysmon events that show **a file being created or written**, which reveals where the malware copied itself.

2025-11-14 20_08_01-Blue team CTF Challenges - RevengeHotels APT Lab _ CyberDefenders — Mozilla Fire.png

1. `To maintain persistence after system reboots, the executable added an entry to a specific registry location. What is the full path of the registry key where the executable added its persistence mechanism?`     `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\svchostAS`
Based on the behavior you already observed (Sysmon Event ID **13** firing and MITRE technique **T1547.001 – Registry Run Keys / Startup Folder**

321.png

1. `A VBS script was deployed as an additional persistence mechanism to maintain the malware's presence. What is the name of the VBS script executed by the malicious executable for persistence?`  `KOoNLZeCGlnQ.vbs`

We should look for **Sysmon Event ID 1 (Process Create)** events where **the parent process is the malware executable.**

addddddddddddda.png

1. `To ensure the malware process couldn't be terminated easily, it used a specific Windows API function to mark itself as critical. What Windows API function does the malicious executable use to mark its process as critical to the system?` `RtlSetProcessIsCritical`
- **Purpose:** Malware uses this to make its process unkillable. Terminating it can crash the system (BSOD).
- **Primary API:** `RtlSetProcessIsCritical` (from `ntdll.dll`)
- **Alternatives / Related APIs:**
    - `NtSetInformationProcess` / `ZwSetInformationProcess` with `ProcessBreakOnTermination`
    - Privilege escalation via `RtlAdjustPrivilege` / `AdjustTokenPrivileges` (`SeDebugPrivilege`)
- **Where to find in malware:**
    - Open the executable in **dnSpy**
    - Search strings / P/Invoke for `RtlSetProcessIsCritical` or `NtSetInformationProcess`
- **Sysmon:** Does **not log API calls**, so this must be found via reverse engineering.
- **Key takeaway:** Anytime you see these API calls in malware, the process is trying to protect itself from termination — a **clear persistence / defense evasion technique**.

<u>If you ever see any of these function names, it’s almost always malware</u>:

- `RtlSetProcessIsCritical`
- `NtSetInformationProcess`
- `ZwSetInformationProcess`
- `ProcessBreakOnTermination`

dsadsadasdasd.png

<u>Collection</u>

1. `The threat actor deployed an additional executable specifically designed for data collection activities. What is the name of the executable dropped for data collection purposes?`  `Flfs6heTV2lb.exe`

While reviewing **Sysmon <u>Event ID 1 (Process Creation)</u>** logs for activity related to the malware (`swchost.exe`), an additional executable was observed being launched from the **Temp** directory:

`C:\Users\Administrator\AppData\Local\Temp\Flfs6heTV2lb.exe`

kjahsdiuhuiasd.png

1. `After gathering sensitive data, the malware compressed the collected information into an archive for exfiltration. What is the exact timestamp when the collected data archive was created? (in 24-hour format)`  `2025-09-28 17:16`

We now filter Symon logs for the newly found `Flfs6heTV2lb.exe` and filter for event ID 11  **(FileCreate).** We see the archive in zip format.

2025-11-15 12_26_57-Blue team CTF Challenges - RevengeHotels APT Lab _ CyberDefenders — Mozilla Fire.png
