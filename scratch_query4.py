import sqlite3

db = sqlite3.connect('data/db/cdr.db')
curs = db.cursor()
curs.execute("SELECT id, original_filename FROM scans WHERE original_filename LIKE '%test 19 material%' ORDER BY id DESC LIMIT 1")
scan = curs.fetchone()
if scan:
    print(f"Scan ID: {scan[0]}")
    curs.execute("SELECT item, reason FROM detections WHERE scan_id = ?", (scan[0],))
    for r in curs.fetchall():
        print(f"Item: {r[0]}, Reason: {r[1]}")
else:
    print("No scan found")
