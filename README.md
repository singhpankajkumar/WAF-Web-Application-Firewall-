ABSTRACT


This project focuses on the design and development of a Reverse Proxy Web Application Firewall (WAF), a security system that safeguards web applications from malicious attacks by filtering, monitoring, and analyzing all HTTP and HTTPS traffic.
A Reverse Proxy WAF sits between clients and backend servers, acting as an intermediary that examines incoming requests and outgoing responses. Unlike traditional WAFs that simply block known attack signatures, this system integrates anomaly-based detection, machine learning models, and feedback mechanisms to adaptively respond to emerging threats.
The system includes the following modules:
	Request Inspection Engine:
•	Uses signature-based detection to block known threats such as SQL Injection, XSS, CSRF, and malicious bots.
•	Employs behavior-based and anomaly detection to identify unknown or zero-day attacks based on unusual traffic patterns.
	Rule & Policy Management:
•	Centralized repository for maintaining rules, policies, and machine learning models.
•	Supports updates from threat intelligence feeds.
	Logging & Monitoring Module:
•	Captures detailed logs of blocked and allowed requests.
•	Provides dashboards and alerts for suspicious activity.
	Response Filtering Module:
•	Sanitizes server responses to prevent leakage of sensitive information, stack traces, or internal system details.
	Feedback Loop Integration:
•	Uses historical logs and threat intelligence to automatically update signatures.
•	Retrains ML models to improve detection accuracy over time.
This project ensures that only legitimate and safe traffic reaches the backend server, reducing vulnerability to cyber-attacks while maintaining performance.



1. Introduction
This chapter explains the working results of the WAF after implementation. The system was tested using different types of requests to see whether it could correctly allow normal traffic and block malicious traffic. The main focus was on how each module behaved in a real request flow.
The project shows that a layered WAF design works better than using only one security method. Each module adds a different type of protection, so the final system becomes more reliable.

2. Request Filtering Result

The first result of the project is that normal requests can pass through the WAF successfully. If the request does not match any attack pattern and does not exceed the rate limit, it is forwarded to the backend server.
At the same time, requests that contain suspicious content are detected and blocked. This shows that the request inspection logic is working as expected and can separate safe traffic from unsafe traffic.

3 Rate Limiting Result

The rate limiter performs as one of the first lines of defense. When the same IP sends too many requests in a short time, the system stops additional requests from that IP.
This is useful against brute-force attacks and repeated automated requests. The sliding window method gives a better result than a fixed window because it avoids boundary abuse and keeps control more consistent.

4 IP Blocking Result

The IP blocking module improves the protection level by tracking repeated suspicious behavior. If an IP keeps triggering attacks, it receives strikes and can eventually be blocked for a short time or permanently.
The blocked IP file shows that the system stores attack sources properly. This means the WAF can remember harmful sources and handle them again if they return later.

<img width="940" height="170" alt="image" src="https://github.com/user-attachments/assets/9b5d0350-0ab7-41ea-8104-dccf0ea9f4fe" />
 
5 Signature Detection Result

The signature detection module is effective against known attacks. It can detect payloads containing common malicious patterns such as SQL injection, XSS, command execution strings, and path traversal sequences.
This result is important because many attacks follow standard patterns. The rule-based system helps stop these quickly without needing heavy computation.

<img width="940" height="373" alt="image" src="https://github.com/user-attachments/assets/9e8bc961-d285-49dc-9fd5-185943d794db" />
 
6 Anomaly Detection Result

The anomaly detection part helps the WAF go beyond fixed signatures. Instead of looking only for known attack strings, it tries to notice behavior that does not look normal.
This is useful because attackers often try to hide attacks using encoding, variation, or unusual request flow. A behavior-based layer makes the WAF more flexible and more modern.

7 Response Sanitization Result

The response sanitization module helps protect the application from information leakage. It removes technical details that should not be visible to the user, such as stack traces or internal debug data.
This result is valuable because even if the backend application makes an error, the WAF reduces the risk of exposing sensitive information. That improves the overall security of the system.

8 Logging and Monitoring Result

The logging system successfully records events such as blocked requests, allowed requests, rate-limited events, and backend issues. These logs are later used by the dashboard to show trends and patterns.
The dashboard makes the system easier to monitor because it converts raw events into readable charts and tables. This gives the administrator a better understanding of what kind of traffic is coming to the server.

<img width="940" height="494" alt="image" src="https://github.com/user-attachments/assets/05e34e56-08fc-4b35-a411-db9593cb3269" />

 
9 Feedback Loop Result

The feedback loop is another useful part of the project. It observes repeated blocked patterns and suggests new rules from them.
This means the system can improve over time instead of staying fixed. It is a good step toward adaptive security because the WAF starts learning from attack history.

<img width="940" height="529" alt="image" src="https://github.com/user-attachments/assets/95f43bff-a902-4b9f-b0e3-5888a1e97a2f" />

 
10 Dashboard Result

The dashboard gives a clear visual view of the WAF performance. It shows attack counts, top IPs, triggered rules, ML status, blocked IPs, and event summaries.
This is useful for both testing and administration. A user does not need to read raw files to understand the system status because the dashboard presents the data in a simple form.

 
<img width="940" height="529" alt="image" src="https://github.com/user-attachments/assets/1c28b4d1-6c2b-4843-84d1-241737e2767f" />


11 Overall Analysis

Overall, the project works as a complete reverse proxy WAF prototype. It combines several layers of protection that work together to inspect, block, and monitor traffic.
The strongest part of the system is that it is practical. It is not only a theory-based project, but a working implementation with real modules, logs, and a dashboard. That makes it suitable for a blackbook report and project presentation.

5.12 Summary
The results show that the WAF can successfully handle normal and malicious requests, block repeated attackers, sanitize responses, and provide monitoring support. The project proves that a layered WAF design can be built effectively using Python and open-source tools.





