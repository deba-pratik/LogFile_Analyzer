# Log Analyzer

A Python-based CLI tool that parses Nginx access logs and performs basic log analysis and security inspection.

## Features

- Parse Nginx access logs
- Count total requests
- Detect error requests (`status >= 400`)
- Calculate error rate
- Identify top 5 suspicious IPs
- Analyze error distribution per IP
- Calculate average response size per endpoint
- Extract paths accessed by the most suspicious IP
- Command-line interface using `argparse`

---

# Project Structure

```text
Log_Analyzer/
│
├── main.py
├── nginx_logs.txt
└── README.md
```

---

# Requirements

- Python 3.10+

No external libraries are required.

---

# How It Works

The analyzer:

1. Reads the log file
2. Parses each line using Regular Expressions
3. Converts valid log lines into `LogRecord` objects
4. Stores records in memory
5. Performs analytics on the parsed data

---

# Supported Log Format

The parser assumes standard Nginx combined log format.

Example:

```text
93.180.71.3 - - [17/May/2015:08:05:53 +0000] "GET /downloads/product_1 HTTP/1.1" 304 0
```

---

# Usage

## Basic Syntax

```bash
python main.py <logfile> [options]
```

Example:

```bash
python main.py nginx_logs.txt --Suspicious_IP
```

---

# Available Commands

## Print All Records

```bash
python main.py nginx_logs.txt --Print_Record
```

Prints all parsed log records.

---

## Print Error Records

```bash
python main.py nginx_logs.txt --Print_Error_Records
```

Prints records whose HTTP status code is `>= 400`.

---

## Show Top 5 Suspicious IPs

```bash
python main.py nginx_logs.txt --Suspicious_IP
```

Displays:
- Top 5 IPs by error count
- Error breakdown by status code

---

## Average Response Size Per Endpoint

```bash
python main.py nginx_logs.txt --Avg_Response_Time
```

Displays average response size for each endpoint.

---

## Print Suspicious Paths

```bash
python main.py nginx_logs.txt --Print_Suspicious_Path
```

Displays:
- Most suspicious IP
- Request paths accessed by that IP

---

# Example Output

```text
----Top 5 IPs By Error Count----

IP: 91.210.145.36
Total Errors: 500
Breakdown: {404: 498, 403: 2}
```

---

# Concepts Used

- Object-Oriented Programming
- Dataclasses
- Regular Expressions
- Dictionaries and Nested Dictionaries
- Sorting with Lambda Functions
- File Handling
- CLI Development with argparse
- Basic Security Analytics

---

# Future Improvements

Possible enhancements:

- Export reports to JSON/CSV
- Real-time log monitoring
- GeoIP lookup
- Graph visualization
- Multithreading
- SIEM integration
- Detection rules for brute-force attacks
- Support for Apache logs

---

# Author

Developed as a Python learning and log analysis project.