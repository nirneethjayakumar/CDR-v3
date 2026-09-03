import pikepdf
from pathlib import Path

# Create a clean PDF
pdf = pikepdf.Pdf.new()
pdf.add_blank_page()
pdf.save("clean.pdf")

# Append fake malware bytes AFTER EOF
with open("clean.pdf", "rb") as f:
    pdf_bytes = f.read()

malicious_pdf_bytes = pdf_bytes + b"\n" + b"MZ" + b"\x90" * 1000

with open("appended.pdf", "wb") as f:
    f.write(malicious_pdf_bytes)

# Now, open the appended PDF in pikepdf and save it, just like the engine does
with pikepdf.Pdf.open("appended.pdf") as p:
    p.save("sanitized.pdf")
    
# Check if the output still has the appended data
with open("sanitized.pdf", "rb") as f:
    data = f.read()
    if b"MZ\x90\x90\x90" in data:
        print("PIKEPDF PRESERVED THE APPENDED DATA!")
    else:
        print("Pikepdf cleaned the appended data.")
