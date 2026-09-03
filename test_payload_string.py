import pikepdf
from pathlib import Path

# Create a blank PDF
pdf = pikepdf.Pdf.new()
pdf.add_blank_page()

# Embed a fake "MZ" payload inside a String object in the Catalog
fake_payload = b"MZ" + b"\x90" * 50000
pdf.Root.MyPayload = fake_payload # pikepdf implicitly converts bytes to pikepdf.String (hex or literal)

pdf.save("test_payload_string.pdf")

# Verify it was saved
with open("test_payload_string.pdf", "rb") as f:
    data = f.read()
    if b"MZ" in data:
        print("Literal MZ found!")
    else:
        print("Literal MZ not found (might be hex encoded)")
        
    # Check if the hex representation is in the file
    hex_mz = b"4D5A"
    if hex_mz in data:
        print("Hex encoded MZ found!")
