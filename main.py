"""
Log Analyzer

Parse an Nginx access log and output:

* Total number of requests
* Error count (status >= 400)
* Error rate
* Top 5 IPs by error request count
* Average response size per endpoint
* Extract request paths associated with the most suspicious IP

Notes:
* Assumes Nginx "combined" log format
* Uses response size (bytes sent), not latency
* Lines that fail parsing are safely ignored

"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional
import argparse

# DATA MODEL
@dataclass(frozen=True)
class LogRecord:
    ip: str
    path: str
    status: int
    size: int


# RECORD CONTAINER + ANALYSIS
class RecordList:

    def __init__(self):
        self.records = []

    

    def join(self, record: LogRecord):
        self.records.append(record)

    

    def count_records(self) -> int:
        return len(self.records)


    def error_count(self) -> int:
        print("\n----Error Records----")
        count = 0
        for r in self.records:
            if r.status >= 400:
                print(r)
                count += 1
        return count

    

    def error_rate(self) -> float:
        if self.count_records() == 0:
            return 0.0
        return (self.error_count() / self.count_records()) * 100

    
    def ip_error_record(self):
        ip_error_dict = {}
        for r in self.records:
            if r.status >= 400:
                if r.ip not in ip_error_dict:
                    ip_error_dict[r.ip] = {}

                ip_error_dict[r.ip][r.status] = (
                    ip_error_dict[r.ip].get(r.status, 0) + 1
                )
        return ip_error_dict


    def top_5_error_ips(self):
        error_dict = self.ip_error_record()
        sorted_ips = sorted(
            error_dict.items(),
            key=lambda item: sum(item[1].values()),
            reverse=True
        )
        return sorted_ips[:5]

    

    def average_response_size(self):
        response_size_dict = {}
        for r in self.records:
            if r.path not in response_size_dict:

                response_size_dict[r.path] = {
                    "total_size": 0,
                    "count": 0
                }
            response_size_dict[r.path]["total_size"] += r.size
            response_size_dict[r.path]["count"] += 1

        return response_size_dict

    

    def most_suspicious_ip(self):

        ip_errors = self.ip_error_record()
        suspicious_ip = max(
            ip_errors,
            key=lambda ip: sum(ip_errors[ip].values())
        )
        return suspicious_ip

    

    def suspicious_paths(self):

        suspicious_ip = self.most_suspicious_ip()
        paths = []
        for r in self.records:
            if r.ip == suspicious_ip:
                paths.append(r.path)
        return suspicious_ip, set(paths)


# PARSER
def parse_line(line: str) -> Optional[LogRecord]:
    pattern = r'(\S+) - - \[.*?\] "\S+ (\S+) \S+" (\d{3}) (\d+)'
    match = re.match(pattern, line)
    if not match:
        return None
    return LogRecord(
        ip=match.group(1),
        path=match.group(2),
        status=int(match.group(3)),
        size=int(match.group(4))
    )



# FILE READER
def read_records(log_file: str) -> RecordList:
    records = RecordList()
    with open(log_file, 'r', encoding='utf-8') as file:
        for line in file:
            record = parse_line(line)
            if record:
                records.join(record)
    return records



# REPORTING FUNCTIONS
def print_total_records(records: RecordList):
    print("\n----Total Number Of Processable Records----\n")
    for r in records.records:
        print(r)
    print("Total Records:", records.count_records())




def print_error_stats(records: RecordList):
    print("\n----Error Statistics----")
    print("Total Error Requests:", records.error_count())
    print(
        "Error Rate:",
        round(records.error_rate(), 2),
        "%"
    )



def print_top_5_ips(records: RecordList):
    print("\n----Top 5 IPs By Error Count----\n")
    top_ips = records.top_5_error_ips()
    for ip, errors in top_ips:
        total_errors = sum(errors.values())
        print(f"\nIP: {ip}")
        print(f"Total Errors: {total_errors}")
        print("Breakdown:", errors)




def print_average_response_size(records: RecordList):
    print("\n----Average Response Size Per Endpoint----\n")
    path_dict = records.average_response_size()
    for path, data in path_dict.items():
        average = data["total_size"] / data["count"]
        print(
            path,
            "->",
            round(average, 2),
            "bytes"
        )


def print_suspicious_paths(records: RecordList):
    suspicious_ip, paths = records.suspicious_paths()
    print("\n----Most Suspicious IP----")
    print(suspicious_ip)
    print("\n----Paths Accessed----")
    for path in paths:
        print(path)


# Parser

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description='****LOG FILE ANALYZER****'
    )

    parser.add_argument(
        'logfile',
        help='Path To Log File'
    )

    parser.add_argument(
        '--Print_Record',
        action='store_true',
        help='Print All Records In Log File'
    )

    parser.add_argument(
        '--Print_Error_Records',
        action='store_true',
        help='Print All Log Records Whose Status >= 400'
    )

    parser.add_argument(
        '--Suspicious_IP',
        action='store_true',
        help='Print Top 5 Suspicious IPs and Error Analysis'
    )

    parser.add_argument(
        '--Avg_Response_Time',
        action='store_true',
        help='Print Average Response Time'
    )

    parser.add_argument(
        '--Print_Suspicious_Path',
        action='store_true',
        help='Print Top 5 Suspicious Path'
    )

    args = parser.parse_args()

    records = read_records(args.logfile)

    if args.Print_Record:
        print_total_records(records)

    if args.Print_Error_Records:
        print_error_stats(records)

    if args.Suspicious_IP:
        print_top_5_ips(records)

    if args.Avg_Response_Time:
        print_average_response_size(records)

    if args.Print_Suspicious_Path:
        print_suspicious_paths(records)