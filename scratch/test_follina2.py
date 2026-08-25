import sys
import os
import shutil
sys.path.append('.')
from db import get_db, init_db
from scan_coordinator import ScanCoordinator
import json

upload_dir = 'data/users/user_3/uploads'
os.makedirs(upload_dir, exist_ok=True)
dest_path = os.path.join(upload_dir, 'follina_mock_final_2.docx')
shutil.copy('scratch/follina_mock2.docx', dest_path)

db = get_db()
try:
    coordinator = ScanCoordinator()
    result = coordinator.scan(
        input_path=dest_path,
        expected_category='OOXML',
        original_filename='follina_mock_final_2.docx',
        user_id=1
    )
    print('Scan ID:', result.scan_id)
    
    row = db.execute('SELECT provenance_json, yara_rules FROM scans WHERE id=?', (result.scan_id,)).fetchone()
    
    if row and row['provenance_json']:
        print('\n=== PROVENANCE JSON ===')
        print(row['provenance_json'][:1000] + ('\n... (truncated)' if len(row['provenance_json']) > 1000 else ''))
        
    if row and row['yara_rules']:
        print('\n=== YARA RULES ===')
        print(row['yara_rules'])
    else:
        print('\nNO YARA RULES SAVED!')
finally:
    db.commit()
    db.close()
