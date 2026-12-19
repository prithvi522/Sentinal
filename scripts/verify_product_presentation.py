from pathlib import Path
from pptx import Presentation

deck = Presentation(Path(__file__).resolve().parents[1] / "SentinelAI_OS_Product_Presentation.pptx")
assert len(deck.slides) == 6, f"Expected 6 slides, got {len(deck.slides)}"
required = ("SentinelAI OS", "Unidirectional Defense", "Technical Approach", "Feasibility", "Impact", "Traceability")
all_text = "\n".join(shape.text for slide in deck.slides for shape in slide.shapes if hasattr(shape, "text"))
missing = [item for item in required if item.lower() not in all_text.lower()]
assert not missing, f"Missing: {missing}"
print(f"Verified {len(deck.slides)} slides; required SentinelAI content is present.")
