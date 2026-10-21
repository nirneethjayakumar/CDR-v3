import pikepdf

def find_large_strings(pdf_path):
    pdf = pikepdf.Pdf.open(pdf_path)
    
    def walk_obj(obj):
        if isinstance(obj, pikepdf.String):
            data = bytes(obj)
            if len(data) > 1000:
                print(f"Found large string of size {len(data)}")
                if data.startswith(b"MZ"):
                    print("It's a masquerading executable!")
        elif isinstance(obj, pikepdf.Dictionary):
            for k, v in obj.items():
                walk_obj(v)
        elif isinstance(obj, pikepdf.Array):
            for v in obj:
                walk_obj(v)
                
    for obj in pdf.objects:
        walk_obj(obj)
        
if __name__ == "__main__":
    find_large_strings("test_payload_string.pdf")
