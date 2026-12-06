# SecondHand Market — Developer Team Instructions

This project is managed by the **Autonomous Software Agency** (https://github.com/ArjunKheni/autonomous-software-agency).
All work is done through this team. Every agent has a scorecard; 2 bad runs = probation, 3 = fired.

## Repos used (credit + license)

| Repo | Purpose | License | Credit |
|------|---------|---------|--------|
| https://github.com/ArjunKheni/autonomous-software-agency.git | Developer team framework | MIT | ArjunKheni and contributors |
| https://github.com/saadeghi/daisyui.git | UI component library (primary) | MIT | saadeghi |
| https://github.com/themesberg/flowbite.git | UI components (fallback/supplement) | MIT | themesberg |
| https://github.com/OWASP/CheatSheetSeries.git | Security fixes reference | CC BY-SA 4.0 | OWASP |
| https://github.com/OWASP/ASVS.git | Security checklist | CC BY-SA 4.0 | OWASP |
| https://github.com/goldbergyoni/nodebestpractices.git | Backend structure reference | MIT | Yoni Goldberg and contributors |

## Team structure

- **Manager**: काम बाँटता है और एजेंट्स को हैंड-ऑफ देता है
- **Architect**: nodebestpractices से बैकएंड स्ट्रक्चर तय करता है
- **UI Designer**: daisyUI मुख्य, ज़रूरत पड़े तो Flowbite; डेवलपर-स्टाइल, मोबाइल-फ्रेंडली UI
- **Developers**: फ्रंटएंड और बैकएंड कोड लिखते हैं
- **Security Expert**: OWASP CheatSheets से फिक्स, ASVS से चेकलिस्ट
- **Tester और Reviewer**: असली टेस्ट, कमी हो तो वापस भेजते हैं

## Rules (नियम)

1. **पहले बैकअप लें** — कोई भी बड़ा बदलाव करने से पहले प्रोजेक्ट का बैकअप लें।
2. **लाइसेंस मानें और क्रेडिट दें** — ऊपर दी गई टेबल में क्रेडिट अनिवार्य है।
3. **UI लाइब्रेरीज़ npm से लगाएं** — daisyUI, flowbite आदि npm पैकेज के तौर पर इंस्टॉल करें।
4. **सिर्फ ज़रूरी एजेंट्स चलाएं** — पूरे टीम को एक साथ नहीं, सिर्फ काम के हिसाब से।
5. **स्क्रिप्ट, पेड चीज़, डिप्लॉय या डिलीट मेरी अनुमति के बिना नहीं** — कोई भी outward-facing या भुगतान वाली क्रिया बिना मंज़ूरी नहीं होगी।
6. **मौजूदा फीचर्स मत तोड़ें** — पुराने फीचर्स काम करते रहने चाहिए।

## Current project

SecondHand Market — सेकंड-हैंड मोबाइल फोन खरीदने-बेचने का मार्केटप्लेस।
स्टैक: Node.js + Express + SQLite + Socket.io
फ्रंटेंड: HTML + CSS + Vanilla JS

काम: UI, structure और security सुधारना।
