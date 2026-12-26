"""Small dependency-free PDF report writer."""
from datetime import datetime

def _escape(value):
    value=str(value).encode("latin-1","replace").decode("latin-1")
    return value.replace("\\","\\\\").replace("(","\\(").replace(")","\\)")

def build_pdf(result):
    lines=["SENTINELSCAN | VULNERABILITY ASSESSMENT", "Authorized security posture report", "",
           f"Target: {result['target']}", f"Assessment: {result['scanned_at']}",
           f"Security score: {result['score']}/100 | Grade {result['grade']}", "", "FINDINGS"]
    if not result["findings"]: lines.append("No findings were reported by the checks that completed.")
    for finding in result["findings"]:
        lines += [f"[{finding['severity'].upper()}] {finding['title']}", finding["detail"], "Remediation: " + finding["recommendation"], ""]
    lines += ["SCOPE", "Bounded HTTP headers, certificate validation and common TCP connection checks.", "This report is not a guarantee of security."]
    wrapped=[]
    for line in lines:
        while len(line)>88:
            cut=line.rfind(" ",0,88)
            if cut<1: cut=88
            wrapped.append(line[:cut]);line=line[cut:].lstrip()
        wrapped.append(line)
    chunks=[wrapped[i:i+46] for i in range(0,len(wrapped),46)] or [[]]
    objects={}; pages=[]
    # Catalog and pages tree are fixed object IDs; each page has its own content stream.
    for index,chunk in enumerate(chunks):
        page_id=3+index*2; stream_id=page_id+1; pages.append(f"{page_id} 0 R")
        commands=["BT","/F1 10 Tf","48 748 Td","14 TL"]
        for line in chunk:
            if index==0 and line.startswith("SENTINELSCAN"):
                commands += ["/F1 15 Tf",f"({_escape(line)}) Tj","/F1 10 Tf","T*"]
            else: commands += [f"({_escape(line)}) Tj","T*"]
        commands.append("ET"); stream="\n".join(commands).encode("latin-1")
        objects[page_id]=f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Contents {stream_id} 0 R >>".encode()
        objects[stream_id]=b"<< /Length "+str(len(stream)).encode()+b" >>\nstream\n"+stream+b"\nendstream"
    objects[1]=b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[2]=(f"<< /Type /Pages /Kids [{' '.join(pages)}] /Count {len(pages)} >>").encode()
    output=bytearray(b"%PDF-1.4\n% SentinelScan\n"); offsets=[0]*(max(objects)+1)
    for obj_id in range(1,max(objects)+1):
        offsets[obj_id]=len(output); output+=f"{obj_id} 0 obj\n".encode()+objects[obj_id]+b"\nendobj\n"
    xref=len(output); output+=f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode()
    for offset in offsets[1:]: output+=f"{offset:010d} 00000 n \n".encode()
    output+=f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
    return bytes(output)
