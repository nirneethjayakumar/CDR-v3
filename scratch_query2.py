import sqlite3
import json

db = sqlite3.connect('data/db/cdr.db')
curs = db.cursor()
curs.execute("SELECT id, scanned_at, original_filename FROM scans WHERE original_filename LIKE '%capstone_research_format%' ORDER BY id DESC")
scans = curs.fetchall()
for s in scans:
    print(f"\nScan ID: {s[0]}, Date: {s[1]}, File: {s[2]}")
    curs.execute("SELECT item, reason FROM detections WHERE scan_id = ?", (s[0],))
    dets = curs.fetchall()
    for d in dets:
        print(f"  - {d[0]}: {d[1]}")
