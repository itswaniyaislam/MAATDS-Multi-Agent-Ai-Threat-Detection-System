\# Wazuh and Security Monitoring



\*\*Project:\*\* MAATDS – Multi-Agent AI Threat Detection System



\*\*Responsible Member:\*\* Dua



\## 1. Overview



This component focuses on endpoint security monitoring and network event collection using Wazuh and Suricata.



\## 2. Wazuh Setup



The following tasks were completed:



\- Installed and configured Wazuh.

\- Accessed Wazuh Manager and Dashboard.

\- Installed and connected a Windows agent.

\- Verified agent connection status.

\- Explored security events and alerts.

\- Tested Wazuh API connectivity.



\*\*Agent Details:\*\*



| Field | Value |

|---|---|

| Agent Name | Dua-Windows |

| Agent ID | 001 |

| IP Address | 192.168.100.23 |

| Status | Active |



\## 3. Suricata Setup



Suricata version 8.0.9 was installed from source.



\- Installed required dependencies.

\- Downloaded and compiled Suricata.

\- Identified the network interface (`eth0`).

\- Verified network packet capture.

\- Generated network event logs in `eve.json`.



\## 4. Wazuh and Suricata Integration



\- Configured Wazuh to monitor `/tmp/suricata-test/eve.json`.

\- Generated 18 JSON records during testing.

\- Validated the JSON records successfully.

\- Verified Wazuh Logcollector monitoring.

\- Restarted Wazuh Manager successfully.



\## 5. Testing Results



| Test | Result |

|---|---|

| Wazuh Manager | Active |

| Wazuh Dashboard | Accessible |

| Windows Agent | Active |

| Suricata Installation | Successful |

| Network Packet Capture | Verified |

| EVE JSON Generation | Verified |

| JSON Validation | Passed |

| Wazuh Log Collection | Verified |



\*\*Note:\*\* During initial testing, Suricata was run with `-S /dev/null`, so signature-based IDS alert detection was not enabled.



\## 6. Summary



Successfully configured Wazuh and Suricata, connected a Windows monitoring agent, verified network event generation, and tested Suricata log collection through Wazuh.

