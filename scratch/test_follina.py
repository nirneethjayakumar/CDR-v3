import sys
sys.path.append('.')
from db import get_db, init_db
from scan_coordinator import ScanCoordinator
import json

init_db()
db = get_db()
try:
    coordinator = ScanCoordinator()
    result = coordinator.scan(
        input_path='scratch/follina_mock.docx',
        expected_category='OOXML',
        original_filename='follina_mock.docx',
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
