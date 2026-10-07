import sqlite3

db = sqlite3.connect('data/db/cdr.db')
curs = db.cursor()
curs.execute("SELECT item, reason FROM detections WHERE scan_id IN (SELECT id FROM scans WHERE original_filename LIKE '%capstone_research_format%')")
for r in curs.fetchall():
    print(f"Item: {r[0]}, Reason: {r[1]}")
