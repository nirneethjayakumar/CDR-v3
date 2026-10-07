import sqlite3

db = sqlite3.connect('data/db/cdr.db')
db.execute("DELETE FROM scans WHERE original_filename LIKE '%capstone%'")
db.commit()
print("Cleared!")
