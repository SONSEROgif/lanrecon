import sys
from docx import Document

path = "/home/goida/Desktop/проект ботнет/Проект архиетктура проекта файла ботнета и его архитектура.docx"
doc = Document(path)

print("=== PARAGRAPHS ===")
for i, p in enumerate(doc.paragraphs):
    t = p.text.strip()
    if t:
        print(f"[{i}] {t}")

print("\n=== TABLES ===")
for ti, table in enumerate(doc.tables):
    print(f"\n--- Table {ti} ---")
    for row in table.rows:
        cells = [c.text.strip().replace("\n", " / ") for c in row.cells]
        print(" | ".join(cells))
