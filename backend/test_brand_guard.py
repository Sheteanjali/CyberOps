
from backend.brand_guard import analyze_brand

result = analyze_brand(
    "https://micros0ft-login.example",
    claimed_brand="microsoft"
)

print("Risk Level:", result["risk_level"])
print("Risk Score:", result["risk_score"])
print("Detection Signals:")

for signal in result["signals"]:
    print("-", signal["finding"])
