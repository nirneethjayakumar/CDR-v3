import sqlite3

db = sqlite3.connect('data/db/cdr.db')
curs = db.cursor()
curs.execute("SELECT original_filename, reason FROM detections JOIN scans ON detections.scan_id = scans.id WHERE original_filename LIKE '%.pptx' AND reason LIKE 'Relationship type%'")
for r in curs.fetchall():
    print(f"File: {r[0]}, Reason: {r[1]}")
