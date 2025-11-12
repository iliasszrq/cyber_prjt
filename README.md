Malware Static & Dynamic Analysis Sandbox Project

Introduction

Malware analysis involves understanding the behaviour and purpose of suspicious executables and files.  It is a core skill in cyber‑security because it helps uncover hidden indicators of compromise (IOCs), improves threat detection, and provides context for incident response ￼.  The goal of the Malware Static & Dynamic Analysis Sandbox project is to set up a secure, isolated environment where benign test malware or academic samples can be examined.  Analysts will perform both static analysis (studying a file without executing it) and dynamic analysis (observing behaviour during execution) to produce IOCs and formal reports.  This project follows a six‑week roadmap and emphasises safety, reproducibility, and documentation.

Why combine static and dynamic analysis?
	•	Static analysis does not execute code; instead, it examines file headers, strings, imports, hashes and other metadata to detect malicious indicators ￼.  Tools like PE‑viewers, string extractors, and disassemblers let analysts inspect the structure of Portable Executable (PE) files and read embedded code without risking infection ￼.  Static analysis provides an initial understanding and highlights suspicious patterns for deeper investigation.
	•	Dynamic analysis runs the executable in a controlled sandbox to observe real‑time behaviour.  Monitoring tools record process creation, filesystem and registry changes, and network communications ￼.  This approach reveals how malware behaves under execution, including any persistence mechanisms, network connections, or system modifications.  Combining both techniques creates a hybrid analysis that delivers a more complete picture of the malware’s functionality ￼.

Prerequisites and Safety Measures

Technical prerequisites
	•	Virtualization – ability to create and manage virtual machines (VMs) using software such as VirtualBox, VMware or Hyper‑V.
	•	Windows basics – familiarity with Windows file systems, registry, process management, and event logging.
	•	Binary formats – understanding the Portable Executable (PE) format and basic reverse‑engineering concepts.

Safety considerations

Creating a malware analysis lab must prioritise safety.  Experts recommend running samples within a VM that is disconnected from the main network ￼.  The VM should be snapshot‑enabled so it can easily revert to a clean state after each experiment.  To prevent the malware from contacting real systems, disable Internet access or provide a simulated sink (e.g., INetSim) that responds to network requests without exposing the external network.  Approved sample sources should be restricted to benign or academic test samples such as the EICAR test file, curated clean executables, or intentionally benign malware.

Project Timeline and Detailed Tasks

Week 1 – Safety & Lab Environment
	1.	Set up an isolated lab network
	•	Configure a host machine to run one or more VMs.  Use snapshot‑enabled virtualization to ensure you can roll back to a known state.
	•	Create a private network for the analysis VM, with no outbound Internet access.  Optionally install a controlled Internet simulator (e.g., INetSim) to capture or emulate network activity.
	2.	Define sample acquisition policy
	•	Restrict sample sources to known benign or academic sets.  Avoid downloading unknown malware at this stage.  The widely used EICAR test file and other curated benign samples are safe starting points.

Week 2 – Static Analysis Tools & Baseline
	1.	Install static‑analysis tools
	•	PE viewers (e.g., PeStudio) – display PE file structure, extract hashes, and identify anomalies like high entropy or suspicious imports ￼.
	•	Strings – extract printable strings to look for URLs, IP addresses or suspicious commands.
	•	ExifTool – inspect file metadata, timestamps and embedded resources.
	•	Disassemblers (e.g., Ghidra) – decompile binaries into human‑readable code for deeper inspection ￼.
	2.	Build a static analysis checklist
	•	Record file hashes (MD5/SHA‑1/SHA‑256) and compile them into a baseline.
	•	List imported DLLs and functions; note any unusual imports.
	•	Search extracted strings for suspicious domains, IPs, or command references ￼.
	•	Examine resource sections (icons, embedded files) for hidden payloads.
	3.	Document baseline system state
	•	Before running samples, capture the VM’s baseline: process list, running services, startup programs, registry keys, and open network ports.  This baseline will help compare changes during dynamic analysis.

Week 3 – Dynamic Instrumentation
	1.	Prepare monitoring tools
	•	Process Monitor (ProcMon) – logs real‑time file system and registry activity and reveals hidden processes ￼.
	•	Sysmon (Windows system service) – records process creation, network connections, and file hashes.
	•	Process Explorer – monitors running processes and DLLs.
	•	Wireshark – captures and analyses network traffic ￼.
	•	API call tracing/debuggers – record calls to operating‑system functions and detect anti‑analysis techniques.
	2.	Snapshot VM baseline
	•	Take a VM snapshot after installing the monitoring tools.  This snapshot will be the starting point for each analysis run.
	3.	Test instrumentation
	•	Execute a benign sample to ensure monitoring tools capture data correctly.  Adjust filters (e.g., exclude noise from system processes) to focus on the sample’s behaviour.

Week 4 – Analysis Runs
	1.	Perform static analysis
	•	Use the Week‑2 checklist to analyse each sample before execution: compute hashes, examine imports, search for suspicious strings, and note anomalies.
	2.	Execute dynamic analysis
	•	Restore the VM snapshot, then run the sample under observation.  Monitor process creation, file and registry modifications, and network communications using the instruments.  Real‑time tools like Process Monitor and Wireshark help you observe file system changes, registry edits and network connections ￼.
	3.	Capture evidence and memory
	•	Save logs and export relevant data (e.g., CSV from ProcMon, PCAP from Wireshark).  If lab policy allows, capture memory dumps to inspect in a static analysis tool later.
	4.	Generate IOCs
	•	From static and dynamic observations, compile IOCs: file hashes, domain names, IP addresses, filenames, mutexes, registry keys, and any artifacts that uniquely identify the sample.

Week 5 – Reporting & Indicator Sharing
	1.	Write analysis reports
	•	Provide a summary of the sample, static findings, dynamic behaviour, and extracted IOCs.  Include process trees, network maps, screenshots and logs.  Explain how each IOC was derived and what it indicates about the malware’s activity.
	2.	Create detection signatures (optional)
	•	Write YARA or Sigma rules based on observed behaviour.  YARA rules identify patterns in files, while Sigma rules describe detection logic for SIEM systems.  Ensure signatures are broad enough to catch variants but not so broad that they produce false positives.
	3.	Peer review
	•	Have classmates or instructors review your reports and signatures to verify clarity and accuracy.

Week 6 – Validation & Cleanup
	1.	Validate IOCs against public intelligence
	•	Use platforms like VirusTotal to check whether your IOCs match known malware or if they appear unique.  Upload only benign or test samples; never upload sensitive or proprietary malware without permission.
	2.	Reset and sanitise
	•	Revert the VM to the clean snapshot.  Delete any collected samples or artifacts to ensure none leave the analysis environment.
	3.	Review lab configuration
	•	Document the final lab setup, tools installed, and procedures followed.  Note any challenges or improvements for future iterations.

Expected Deliverables
	•	Analysis reports for each sample, containing static and dynamic findings, IOCs, and diagrams.
	•	IOC lists summarising file hashes, domains, IPs, filenames, mutexes and registry keys.
	•	Detection signatures – YARA or Sigma rules (if generated).
	•	Lab configuration notes – virtualization settings, network isolation, installed tools, and snapshot management procedures.

Conclusion

Building a malware analysis sandbox teaches students how to safely detonate and examine executables.  The project’s structured six‑week timeline introduces them to both static and dynamic analysis.  By the end, participants will have learned how to set up a secure lab, instrument it with analysis tools, collect and interpret IOCs, and document their findings for others.  Such skills are fundamental for anyone pursuing a career in cyber‑security or digital forensics.