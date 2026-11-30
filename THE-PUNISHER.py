#!/usr/bin/env python3
import argparse, base64, collections, csv, datetime as dt, email, email.policy
import hashlib, html, http.cookiejar, json, os, platform, random, re, secrets
import shutil, socket, ssl, string, subprocess, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request, zipfile, threading, signal
import ipaddress, shlex, contextlib, concurrent.futures, ast, importlib.util
from pathlib import Path
from xml.etree import ElementTree as ET

APP = "THE-PUNISHER"
CASE_DIR = Path("punisher_cases").resolve()
CACHE_DIR = CASE_DIR / ".cache"
TOOLS_DIR = CASE_DIR / ".tools"
CHAIN_GENESIS = "0" * 64
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
BROWSER_UA = USER_AGENT
ACK_FILE = CASE_DIR / ".authorized_use_ack"
ACTIVE_CASE_FILE = CASE_DIR / ".active_case"
CACHE_TTL_SECONDS = 6 * 60 * 60
MAX_REDIRECTS = 10
MAX_BODY_BYTES = 3_000_000
MAX_HTML_PREVIEW = 4000

SUSPICIOUS_STRINGS = (b"powershell -enc", b"powershell -e ", b"mimikatz", b"meterpreter",
                      b"keylog", b"ransomware", b"credential dump", b"reverse shell",
                      b"xmrig", b"lsass", b"sekurlsa", b"reflective load",
                      b"virtualalloc", b"createremotethread")

LANG_PATTERNS = [
    ("en", r"\b(kill|murder|hurt|beat|shoot|stab)\s+(you|u|her|him|them)\b", "threat:violence"),
    ("en", r"\b(i will|i'll|i'ma|ima|gonna)\s+(find|come|get|kill|hurt|expose)\s+you\b", "threat:stalking"),
    ("en", r"\b(send|share|leak|post|publish|expose)\s+(the\s+)?(pic|pics|photo|photos|image|images|video|videos|nude|nudes)\b", "sextortion:leak-threat"),
    ("en", r"\b(send|transfer|pay|deposit|wire)\s+.{0,40}(btc|bitcoin|usdt|eth|crypto|wallet|monero|xmr)\b", "fraud:crypto-demanded"),
    ("en", r"\b(gift\s*cards?|itunes|amazon card|google play card|steam card)\b", "fraud:gift-card-ask"),
    ("en", r"\b(otp|one[- ]?time[- ]?(code|password)|verification code|2fa code|auth code)\b", "fraud:otp-request"),
    ("en", r"\b(seed\s*phrase|recovery\s*phrase|private\s*key|keystore|mnemonic)\b", "fraud:seed-request"),
    ("en", r"\b(bit\.ly|tinyurl|t\.co|is\.gd|cutt\.ly|shorturl|rebrand\.ly|ow\.ly)/\S+", "suspicious:shortened-url"),
    ("en", r"\b(you('| a)re (dead|finished|done)|watch your back|sleep with one eye)\b", "threat:menace"),
    ("en", r"\b(love|darling|honey|sweetheart|babe).{0,60}(money|cash|btc|wallet|send|transfer|payment)\b", "fraud:romance-bait"),
    ("en", r"\b(arrest|police|cbi|fbi|customs|interpol|irs|tax).{0,40}(fine|fee|pay|penalty)\b", "fraud:police-impersonation"),
    ("en", r"\b(crypto|investment|forex|trading).{0,40}(guaranteed|profit|return|double|triple)\b", "fraud:investment"),
    ("en", r"\b(click|tap|open|visit).{0,30}(link|url|below).{0,40}(verify|confirm|unlock)\b", "phish:click-bait"),
    ("bn", r"(মেরে ফেলব|খুন করব|মারব|ধরব|গুলি করব)", "threat:violence"),
    ("bn", r"(টাকা|পেমেন্ট|বিকাশ|নগদ|রকেট).{0,30}(পাঠাও|পাঠান|দাও|দেন|করেন)", "fraud:money-ask"),
    ("bn", r"(ছবি|ভিডিও|ভিডিওটি).{0,30}(ফাঁস|ছড়িয়ে|পাঠাও|পাঠাব|পোস্ট)", "sextortion:leak-threat"),
    ("bn", r"(ওটিপি|ভেরিফিকেশন কোড|পিন).{0,30}(বল|দিন|পাঠাও|শেয়ার)", "fraud:otp-request"),
    ("hi", r"(मार डालूँगा|जान से मार|ख़त्म कर|मारूंगा|गोली मारूंगा)", "threat:violence"),
    ("hi", r"(पैसे|पैसा|पेमेंट|upi|paytm|phonepe|gpay).{0,30}(भेजो|भेज दो|दो|दीजिए|करो)", "fraud:money-ask"),
    ("hi", r"(फोटो|तस्वीर|वीडियो).{0,30}(लीक|फैला|वायरल|भेज|पोस्ट)", "sextortion:leak-threat"),
    ("hi", r"(otp|ओटीपी|पिन|सत्यापन कोड).{0,30}(बताओ|भेजो|दो)", "fraud:otp-request"),
    ("ar", r"(سأقتلك|سأذبحك|سأؤذيك|سأضربك|سأطلق النار)", "threat:violence"),
    ("ar", r"(ارسل|أرسل|حوّل|ادفع).{0,30}(بيتكوين|عملة|محفظة|مال|دولار)", "fraud:money-ask"),
    ("ar", r"(الرمز السري|كلمة المرور|رمز التحقق|otp).{0,30}(أعطني|ارسل|شارك)", "fraud:otp-request"),
    ("ar", r"(الصور|الفيديو|الصورة).{0,30}(سأنشر|سأرسل|سأفشي|سأفضح)", "sextortion:leak-threat"),
    ("zh", r"(杀|砍|打死|弄死|揍)(你|他|她|你们)", "threat:violence"),
    ("zh", r"(发|转|打|付)(钱|款|红包|账).{0,30}(给我|过来|过来吧|马上)", "fraud:money-ask"),
    ("zh", r"(验证码|动态码|支付密码|otp|银行密码).{0,30}(告诉|发|给我)", "fraud:otp-request"),
    ("zh", r"(照片|裸照|视频).{0,30}(发出去|曝光|群发|散播|公开)", "sextortion:leak-threat"),
    ("zh", r"(比特币|usdt|以太坊|钱包地址)", "fraud:crypto-demanded"),
    ("zh-TW", r"(殺|砍|打死|弄死|揍)(你|他|她|你們)", "threat:violence"),
    ("zh-TW", r"(發|轉|打|付)(錢|款|紅包|帳).{0,30}(給我|過來)", "fraud:money-ask"),
    ("zh-TW", r"(?<![A-Za-z0-9])(驗證碼|動態碼|支付密碼|otp|銀行密碼)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("zh-TW", r"(照片|裸照|影片).{0,30}(發出去|曝光|群發|散播)", "sextortion:leak-threat"),
    ("ja", r"(殺す|殺してやる|殴る|ぶっ殺す|撃つ)", "threat:violence"),
    ("ja", r"(送金|振込|支払|払って).{0,30}(円|ビットコイン|暗号資産|ウォレット)", "fraud:money-ask"),
    ("ja", r"(?<![A-Za-z0-9])(認証コード|ワンタイムパスワード|暗証番号|otp)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("ja", r"(画像|写真|動画).{0,30}(ばらまく|公開|晒す|送る)", "sextortion:leak-threat"),
    ("tl", r"(papatayin|sasaktan|bugbugin|babarilin).{0,30}(kita|ka|siya)", "threat:violence"),
    ("tl", r"(magpadala|ipadala|ibigay).{0,30}(pera|gcash|maya|bayad)", "fraud:money-ask"),
    ("tl", r"(otp|verification code|pin code).{0,30}(ibigay|ipadala|sabihin)", "fraud:otp-request"),
    ("tl", r"(larawan|litrato|video).{0,30}(ikalat|i-post|ipakalat|ipadala)", "sextortion:leak-threat"),
    ("ceb", r"(patyon|sagpaon|bunalan|pusilon).{0,30}(tika|ka|siya)", "threat:violence"),
    ("ceb", r"(padala|padalhan).{0,30}(kwarta|gcash|maya|bayad)", "fraud:money-ask"),
    ("ceb", r"(otp|verification code|pin).{0,30}(ihatag|ipadala)", "fraud:otp-request"),
    ("ceb", r"(litrato|hulagway|video).{0,30}(ipakaylap|i-post|ipadala)", "sextortion:leak-threat"),
    ("jv", r"(mateni|gebuk|gebuki|nyakitake|nembak).{0,30}(koe|kowe|dheweke)", "threat:violence"),
    ("jv", r"(kirim|transfer|bayar).{0,30}(duit|dana|ovo|gopay)", "fraud:money-ask"),
    ("jv", r"(?<![A-Za-z0-9])(otp|kode verifikasi|pin|sandi)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("jv", r"(foto|gambar|video).{0,30}(sebar|viralkan|posting)", "sextortion:leak-threat"),
    ("su", r"(maehan|neunggeulan|nyiksa|nembak).{0,30}(maneh|anjeun|manéhna)", "threat:violence"),
    ("su", r"(kirim|transfer|mayar).{0,30}(duit|dana|ovo|gopay)", "fraud:money-ask"),
    ("su", r"(?<![A-Za-z0-9])(otp|kode verifikasi|pin|sandi)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("su", r"(foto|gambar|vidéo).{0,30}(nyebarkeun|viralkan|posting)", "sextortion:leak-threat"),
    ("syl", r"(মারফেলতাম|খুন করতাম|ধরতাম|গুলিবার করতাম)", "threat:violence"),
    ("syl", r"(টাকা|বিকাশ|নগদ|রকেট).{0,30}(পাঠাও|দেও|পাঠা)", "fraud:money-ask"),
    ("syl", r"(ছবি|ভিডিও).{0,30}(ফাঁস|ছড়াও|পাঠাও)", "sextortion:leak-threat"),
    ("syl", r"(?<![A-Za-z0-9])(ওটিপি|ভেরিফিকেশন কোড|পিন)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("ctg", r"(মারবার|খুন করবার|ধরবার|গুলিবার করবার)", "threat:violence"),
    ("ctg", r"(টেঁকা|বিকাশ|নগদ|রকেট).{0,30}(পাঠাও|দে|পাঠা)", "fraud:money-ask"),
    ("ctg", r"(ছবি|ভিডিও).{0,30}(ফাঁইস|ছড়া|পাঠা)", "sextortion:leak-threat"),
    ("ctg", r"(?<![A-Za-z0-9])(ওটিপি|ভেরিফিকেশন|পিন)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("tr", r"(öldürürüm|seni gebertirim|döverim|kırarım|vururum)", "threat:violence"),
    ("tr", r"(para|ödeme|havale|iban).{0,30}(gönder|yatır|gönderin|yatırın)", "fraud:money-ask"),
    ("tr", r"(?<![A-Za-z0-9])(otp|doğrulama kodu|şifre|pin)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("tr", r"(fotoğraf|resim|video).{0,30}(yayınla|ifşa|paylaş|dağıt)", "sextortion:leak-threat"),
    ("de", r"\b(umbringen|töten|schlagen|fertig machen|erschießen)\b.{0,40}(dich|sie|ihn)", "threat:violence"),
    ("de", r"\b(geld|zahlung|überweisung|iban).{0,30}(senden|überweisen|zahlen)\b", "fraud:money-ask"),
    ("de", r"\b(otp|bestätigungscode|tan|passwort)\b", "fraud:otp-request"),
    ("de", r"\b(foto|bild|video).{0,30}(veröffentlichen|posten|weiterleiten|leaken)\b", "sextortion:leak-threat"),
    ("fr", r"\b(je vais te tuer|te frapper|te buter|te défoncer|te descendre)\b", "threat:violence"),
    ("fr", r"\b(envoie|envoyer|virement|payer).{0,30}(argent|bitcoin|btc|euros?)\b", "fraud:money-ask"),
    ("fr", r"\b(code otp|code de vérification|mot de passe|code confidentiel)\b", "fraud:otp-request"),
    ("fr", r"\b(photo|image|vidéo|nue).{0,30}(publier|diffuser|partager|leaker)\b", "sextortion:leak-threat"),
    ("ru", r"(убью|прикончу|изобью|покалечу|застрелю)", "threat:violence"),
    ("ru", r"(переведи|скинь|оплати|отправь).{0,30}(деньги|рубли|биткоин|btc|карту)", "fraud:money-ask"),
    ("ru", r"(?<![A-Za-z0-9])(код подтверждения|пароль|пин-код|otp)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("ru", r"(фото|видео|снимки).{0,30}(опубликую|разошлю|выложу|слить)", "sextortion:leak-threat"),
    ("ta", r"(கொலை|கொல்ல|அடிப்பேன்|தாக்குவேன்|சுடுவேன்)", "threat:violence"),
    ("ta", r"(பணம்|பணத்தை|upi|gpay|paytm).{0,30}(அனுப்பு|கொடு|செலுத்து)", "fraud:money-ask"),
    ("ta", r"(?<![A-Za-z0-9])(otp|சரிபார்ப்பு குறியீடு|கடவுச்சொல்|பின்)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("ta", r"(படம்|புகைப்படம்|வீடியோ).{0,30}(பரப்பு|வெளியிடு|அனுப்பு)", "sextortion:leak-threat"),
    ("ml", r"(കൊല്ലും|അടിക്കും|തല്ലും|നശിപ്പിക്കും|വെടിവയ്ക്കും)", "threat:violence"),
    ("ml", r"(പണം|പേയ്മെന്റ്|upi|gpay|paytm).{0,30}(അയക്കൂ|തരൂ|നൽകൂ)", "fraud:money-ask"),
    ("ml", r"(?<![A-Za-z0-9])(otp|സ്ഥിരീകരണ കോഡ്|പാസ്‌വേഡ്|പിൻ)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("ml", r"(ഫോട്ടോ|ചിത്രം|വീഡിയോ).{0,30}(പ്രചരിപ്പിക്കും|പുറത്തുവിടും|അയക്കും)", "sextortion:leak-threat"),
    ("ko", r"(죽여|죽인다|때릴|패버릴|쏠거야)", "threat:violence"),
    ("ko", r"(돈|송금|입금|계좌).{0,30}(보내|보내줘|이체|입금해)", "fraud:money-ask"),
    ("ko", r"(?<![A-Za-z0-9])(인증번호|otp|비밀번호|핀번호)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("ko", r"(사진|영상|동영상).{0,30}(유포|공개|퍼뜨릴|뿌릴)", "sextortion:leak-threat"),
    ("id", r"(bunuh|habisi|hajar|pukul|tembak).{0,30}(kamu|kau|dia)", "threat:violence"),
    ("id", r"(kirim|transfer|bayar).{0,30}(uang|dana|ovo|gopay|shopeepay)", "fraud:money-ask"),
    ("id", r"(?<![A-Za-z0-9])(otp|kode verifikasi|pin|kata sandi)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("id", r"(foto|gambar|video).{0,30}(sebar|viralkan|posting|sebarkan)", "sextortion:leak-threat"),
    ("my", r"(သတ်မယ်|ရိုက်မယ်|နှိပ်စက်မယ်|ဖျက်ဆီးမယ်|ပစ်မယ်)", "threat:violence"),
    ("my", r"(ပိုက်ဆံ|ငွေ|kbz|wave|aya).{0,30}(ပို့|လွှဲ|ပေး)", "fraud:money-ask"),
    ("my", r"(?<![A-Za-z0-9])(otp|အတည်ပြုကုဒ်|စကားဝှက်|ပင်နံပါတ်)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("my", r"(ဓာတ်ပုံ|ဗီဒီယို).{0,30}(ဖြန့်|တင်မယ်|ပို့မယ်|ဖျက်မယ်)", "sextortion:leak-threat"),
    ("vi", r"(giết|đánh|đập|chém|bắn).{0,30}(mày|bạn|nó)", "threat:violence"),
    ("vi", r"(chuyển|gửi|nộp|thanh toán).{0,30}(tiền|khoản|ví|momo|zalopay)", "fraud:money-ask"),
    ("vi", r"(?<![A-Za-z0-9])(mã otp|mã xác minh|mật khẩu|mã pin)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("vi", r"(ảnh|hình|video).{0,30}(phát tán|đăng|chia sẻ|lan truyền)", "sextortion:leak-threat"),
    ("ne", r"(मार्छु|मार्छौ|पिट्छु|खतम गर्छु|गोली हान्छु)", "threat:violence"),
    ("ne", r"(पैसा|रकम|भुक्तानी|esewa|khalti).{0,30}(पठाउ|तिर|दे)", "fraud:money-ask"),
    ("ne", r"(?<![A-Za-z0-9])(otp|प्रमाणीकरण कोड|पासवर्ड|पिन)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("ne", r"(फोटो|तस्बिर|भिडियो).{0,30}(सार्वजनिक|पठाउ|फैलाउ)", "sextortion:leak-threat"),
    ("ur", r"(مار ڈالوں گا|قتل کروں گا|پیٹوں گا|ختم کر دوں گا|گولی ماروں گا)", "threat:violence"),
    ("ur", r"(پیسے|رقم|ادائیگی|easypaisa|jazzcash).{0,30}(بھیج|دو|ادا کرو)", "fraud:money-ask"),
    ("ur", r"(?<![A-Za-z0-9])(otp|تصدیقی کوڈ|پاس ورڈ|پن)(?![A-Za-z0-9])", "fraud:otp-request"),
    ("ur", r"(تصویر|فوٹو|ویڈیو).{0,30}(شیئر|پھیلا|بھیج|شائع)", "sextortion:leak-threat"),
    ("sv", r"\b(döda|slå|misshandla|krossa|skjuta)\b.{0,30}(dig|henne|honom)", "threat:violence"),
    ("sv", r"\b(skicka|betala|överför).{0,30}(pengar|kr|bitcoin|btc|swish)\b", "fraud:money-ask"),
    ("sv", r"\b(engångskod|otp|verifieringskod|bankid|lösenord)\b", "fraud:otp-request"),
    ("sv", r"\b(foto|bild|video).{0,30}(publicera|sprida|läcka|posta)\b", "sextortion:leak-threat"),
    ("es", r"\b(te voy a matar|te mato|te pego|te reviento|te disparo)\b", "threat:violence"),
    ("es", r"\b(envía|manda|transfiere|paga).{0,30}(dinero|bitcoin|btc|euros|pesos)\b", "fraud:money-ask"),
    ("es", r"\b(código otp|código de verificación|contraseña|pin)\b", "fraud:otp-request"),
    ("es", r"\b(foto|imagen|video|pack).{0,30}(publicar|difundir|filtrar|compartir)\b", "sextortion:leak-threat"),
    ("pt", r"\b(vou te matar|te mato|te bato|te arrebento|te balear)\b", "threat:violence"),
    ("pt", r"\b(envie|mande|transfira|pague).{0,30}(dinheiro|bitcoin|btc|reais|pix)\b", "fraud:money-ask"),
    ("pt", r"\b(código otp|código de verificação|senha|pin)\b", "fraud:otp-request"),
    ("pt", r"\b(foto|imagem|vídeo|nudes).{0,30}(publicar|vazar|espalhar|compartilhar)\b", "sextortion:leak-threat"),
]

SENSITIVITY = {
    "high": None,
    "medium": {"threat:violence","threat:stalking","threat:menace","sextortion:leak-threat","fraud:crypto-demanded","fraud:police-impersonation","fraud:seed-request","fraud:romance-bait","fraud:investment","phish:click-bait"},
    "low": {"threat:violence","threat:stalking","sextortion:leak-threat","fraud:crypto-demanded","fraud:police-impersonation"},
}

THREAT_PATTERNS = [(loc, re.compile(pat, re.IGNORECASE | re.UNICODE), label) for loc, pat, label in LANG_PATTERNS]

PRIVATE_NETS = [
    re.compile(r"^10\."), re.compile(r"^127\."), re.compile(r"^169\.254\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[0-1])\."), re.compile(r"^192\.168\."),
    re.compile(r"^0\."), re.compile(r"^::1$"), re.compile(r"^::$"),
    re.compile(r"^fc", re.IGNORECASE), re.compile(r"^fd", re.IGNORECASE),
    re.compile(r"^fe80:", re.IGNORECASE),
]

SUSPICIOUS_TLDS = {"tk","ml","ga","cf","gq","zip","mov","xyz","top","click","country","stream","download","loan","work","men","review","science","party","gdn","racing","win","bid","date","faith","accountant","cricket"}

KNOWN_BRANDS = ("paypal","apple","microsoft","google","amazon","netflix","facebook","instagram","whatsapp","telegram","binance","coinbase","metamask","blockchain","bank","hdfc","icici","sbi","axis","bkash","nagad","rocket","easypaisa","jazzcash","gcash","maya","dana","ovo","gopay","shopeepay","paytm","phonepe","upi","alipay","wechat","sberbank","tinkoff","revolut","monzo","chase","wellsfargo","citi","line","kakaotalk","naver","yandex","vk","qq","taobao","jd","pixiv","rakuten","mercado","nubank","itau","bradesco","santander","bbva","banorte","caixa","bb","inter","picpay","stripe","venmo","cashapp","zelle","wise","westernunion","moneygram","skrill","neteller","adp","docusign","dropbox","icloud","outlook","office365")

PHISHING_KEYWORDS = {
    "en": ("verify","verify-account","confirm","confirm-identity","secure","security","signin","sign-in","log-in","login","account-suspended","account-limited","unlock","restore","billing","invoice","refund","wallet-connect","airdrop","claim","giveaway","bonus","reward","gift","urgent","suspended","locked","update-payment","re-activate","reactivate","session-expired","validate","authenticate"),
    "bn": ("যাচাই","নিশ্চিত","লগইন","সাইনইন","পাসওয়ার্ড","ওটিপি","অ্যাকাউন্ট","বিকাশ","নগদ","রকেট","টাকা","পুরস্কার","উপহার","স্থগিত","লক","আপডেট"),
    "hi": ("सत्यापन","पुष्टि","लॉगिन","साइनइन","पासवर्ड","ओटीपी","खाता","भुगतान","इनाम","उपहार","पैसा","बैंक","निलंबित","लॉक"),
    "ar": ("تحقق","تأكيد","تسجيل","دخول","كلمة المرور","رمز التحقق","حساب","محفظة","جائزة","هدية","مال","معلق","مقفل"),
    "zh": ("验证","确认","登录","密码","验证码","账户","钱包","奖励","礼品","红包","支付","暂停","锁定","更新"),
    "zh-TW": ("驗證","確認","登錄","密碼","驗證碼","帳戶","錢包","獎勵","禮品","紅包","支付","暫停","鎖定","更新"),
    "tr": ("doğrula","onayla","giriş","şifre","otp","hesap","cüzdan","ödül","hediye","para","banka","askıya","kilit"),
    "es": ("verificar","confirmar","iniciar sesión","contraseña","código","cuenta","cartera","premio","regalo","dinero","suspendido","bloqueado"),
    "pt": ("verificar","confirmar","entrar","senha","código","conta","carteira","prêmio","presente","dinheiro","suspenso","bloqueado"),
    "ru": ("подтвердить","проверить","вход","пароль","код","аккаунт","кошелек","приз","подарок","деньги","заблокирован"),
    "id": ("verifikasi","konfirmasi","masuk","kata sandi","kode","akun","dompet","hadiah","uang","ditangguhkan","terkunci"),
}

COUNTRY_TLDS = {
    "bd":"Bangladesh","in":"India","pk":"Pakistan","us":"United States","uk":"United Kingdom","gb":"United Kingdom","au":"Australia","ca":"Canada","ng":"Nigeria","ph":"Philippines","br":"Brazil","za":"South Africa","my":"Malaysia","sg":"Singapore","nz":"New Zealand","ie":"Ireland","de":"Germany","fr":"France","id":"Indonesia","vn":"Vietnam","th":"Thailand","eg":"Egypt","sa":"Saudi Arabia","mx":"Mexico","ar":"Argentina","tr":"Turkey","ru":"Russia","cn":"China","jp":"Japan","kr":"South Korea","nl":"Netherlands","se":"Sweden","ch":"Switzerland","ae":"UAE","ke":"Kenya",
}

PHONE_CARRIERS = {
    "880":"Bangladesh","91":"India","92":"Pakistan","1":"USA/Canada","44":"United Kingdom","61":"Australia","64":"New Zealand","234":"Nigeria","63":"Philippines","55":"Brazil","27":"South Africa","60":"Malaysia","65":"Singapore","353":"Ireland","49":"Germany","33":"France","62":"Indonesia","84":"Vietnam","66":"Thailand","20":"Egypt","966":"Saudi Arabia","52":"Mexico","54":"Argentina","90":"Turkey","7":"Russia","86":"China","81":"Japan","82":"South Korea","31":"Netherlands","46":"Sweden","41":"Switzerland","971":"UAE","254":"Kenya",
}

BANNER_ART = r"""
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣠⣤⣴⣶⣶⡆⠀⠀⠀⠀⢰⣶⣶⣦⣤⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣴⣾⣿⣿⣿⣿⠿⠋⠀⠀⠀⠀⠀⠀⠙⠻⣿⣿⣿⣿⣷⣦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣴⣿⣿⣿⣿⡿⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠙⢿⣿⣿⣿⣿⣦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣰⣿⣿⣿⣿⡿⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⢻⣿⣿⣿⣿⣆⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣼⣿⣿⣿⣿⡟⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠹⣿⣿⣿⣿⣧⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣾⣿⣿⣿⣿⡟⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢿⣿⣿⣿⣿⣧⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣸⣿⣿⣿⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣿⣿⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⣿⡇⠀⠀⠀⠀⠀⠀⣀⣠⣤⣤⣤⣤⣤⣤⣀⣀⠀⠀⠀⠀⠀⠀⢸⣿⣿⣿⣿⣿⣿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣿⣿⣿⣿⣿⣧⠀⢀⣠⣴⣾⠿⠟⠛⠛⠛⠛⠛⠛⠛⠻⠿⢿⣷⣦⣄⠀⠀⣾⣿⣿⣿⣿⣿⣿⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣿⣿⣿⣿⣿⣿⣧⢿⡿⠋⠀⣀⣤⣴⣶⣶⣶⣶⣶⣶⣤⣤⡀⠈⠛⢿⡿⣼⣿⣿⣿⣿⣿⣿⣿⠇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⣿⣿⡿⠃⢀⣴⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣤⡀⠘⢿⣿⣿⣿⣿⣿⣿⣿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⢀⣠⣴⣾⣿⣿⣿⣿⣿⣿⣿⠏⠀⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣄⠀⢻⣿⣿⣿⣿⣿⣿⣿⣿⣦⣄⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⢀⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡏⠀⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡆⠈⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⡀⠀⠀⠀⠀⠀
⠀⠀⠀⢀⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡇⢠⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠀⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⡀⠀⠀⠀
⠀⠀⣰⣿⣿⣿⣿⣿⣿⣿⣿⡿⠿⠿⠿⠿⠿⠇⠘⣿⡟⠙⠿⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠟⠛⢻⣿⠀⠸⠿⠿⠿⠿⠿⠿⣿⣿⣿⣿⣿⣿⣿⣿⡄⠀⠀
⠀⣰⣿⣿⣿⣿⣿⡿⠋⠁⠀⠀⠀⣿⣿⣿⣿⡇⠀⣿⣧⠀⠀⠀⠉⠻⢿⣿⣿⣿⣿⣿⣿⡿⠟⠁⠀⠀⠀⣼⡟⠀⣾⣿⣿⣿⣷⠀⠀⠀⠉⠛⢿⣿⣿⣿⣿⣿⡄⠀
⢀⣿⣿⣿⣿⡿⠋⠀⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⡄⠘⣿⣷⣤⣀⣀⡀⠀⣈⣩⣿⣿⣍⣁⠀⣀⣀⣀⣠⣼⣿⠇⢠⣿⣿⣿⣿⡟⠀⠀⠀⠀⠀⠀⠙⢿⣿⣿⣿⣷⠀
⣸⣿⣿⣿⡿⠀⠀⠀⠀⠀⠀⠀⠀⢹⣿⣿⣿⣿⡟⠀⣨⣿⣿⣿⣿⣿⣿⣿⡿⢀⡀⢿⣿⣿⣿⣿⣿⣿⣿⣿⠀⢸⣿⣿⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠈⢿⣿⣿⣿⡇
⣿⣿⣿⣿⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⣿⡇⠀⣿⣿⣿⡿⠛⠉⣿⣿⣧⣾⣷⣼⣿⣿⡟⠋⠉⢻⣿⡿⠀⣸⣿⣿⣿⣿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⣿⣿⣿⡇
⣿⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠸⣿⣿⣿⣿⣄⠈⠋⠉⠒⠀⠀⣿⣿⣿⣿⢿⡟⣻⣿⡇⠀⠀⠙⠉⣀⣴⣿⣿⣿⣿⠇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⡇
⢹⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠹⣿⣿⣿⣿⣿⣾⣷⣄⡀⠀⣿⣿⣿⣿⢸⡇⣿⣿⠀⢀⣠⣾⣿⣿⣿⣿⣿⣿⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣿⡇
⠘⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⢿⣿⣿⣿⣿⣿⣿⣿⠀⢹⣿⢸⣿⢸⡇⣿⡿⠀⣿⣿⣿⣿⣿⣿⣿⡿⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣿⠁
⠀⠙⠟⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠙⠻⣿⣿⣿⣿⡿⠀⢸⣿⢸⣿⢸⡇⣿⡇⠀⣿⣿⣿⣿⣿⠟⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⠿⠃⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠙⠿⡿⣱⡆⠸⣿⢸⣿⣿⡇⣿⡇⠀⣞⠿⠟⠛⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⣀⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣴⣿⣷⣄⣈⡈⠉⠈⢁⣉⣁⣴⣿⣦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⢿⣿⣷⣦⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣤⣶⣿⣿⡟⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠙⢿⣿⣿⣿⣿⣷⣶⣶⣤⣶⣶⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⢻⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣶⣤⣶⣶⣾⣿⣿⣿⣿⡿⠋⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠙⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠛⠁⠀⠀⠈⠛⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⠋⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠙⠛⠛⠿⠿⠿⠿⠿⠿⠿⠛⠋⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠛⠛⠿⠿⠿⠿⠿⠿⠿⠛⠛⠋⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
"""

TITLE_ART = r"""
  ________  ________     ____  __  ___   ___________ __  ____________ 
 /_  __/ / / / ____/    / __ \/ / / / | / /  _/ ___// / / / ____/ __ \
  / / / /_/ / __/______/ /_/ / / / /  |/ // / \__ \/ /_/ / __/ / /_/ /
 / / / __  / /__/_____/ ____/ /_/ / /|  // / ___/ / __  / /___/ _, _/ 
/_/ /_/ /_/_____/    /_/    \____/_/ |_/___//____/_/ /_/_____/_/ |_|  
"""

def _c(txt, code):
    return f"\033[{code}m{txt}\033[0m"

def _neon_gradient(text):
    colors = ["\033[38;5;46m","\033[38;5;50m","\033[38;5;51m","\033[38;5;45m","\033[38;5;39m","\033[38;5;33m","\033[38;5;27m"]
    return "".join(colors[i % len(colors)] + ch + "\033[0m" for i, ch in enumerate(text))

def _center_block(text, width=78):
    return "\n".join(" " * max(0, (width - len(l)) // 2) + l for l in text.splitlines())

def banner():
    os.system("clear" if os.name != "nt" else "cls")
    print(_neon_gradient(_center_block(BANNER_ART, 78)))
    print(_c(_center_block(TITLE_ART, 78), "92"))
    print()
    print(_c("  " + "═" * 76, "90"))
    print(_c("  ◢◤ DEFENSIVE OSINT • FORENSICS • VICTIM SUPPORT ◥◣".center(76), "93"))
    print(_c(f"  ◢◤ LOCALES: {len({p[0] for p in LANG_PATTERNS})}  •  AUTHORIZED USE ONLY ◥◣".center(76), "91"))
    print(_c("  ◢◤ SELF-POWERED • NO EXTERNAL APIs • TAMPER-EVIDENT ◥◣".center(76), "92"))
    print(_c("  " + "═" * 76, "90") + "\n")

def section(title):
    print("\n" + _c("┏" + "━" * 76 + "┓", "94"))
    print(_c("┃ ", "94") + _c(title.ljust(74), "1;96") + _c(" ┃", "94"))
    print(_c("┗" + "━" * 76 + "┛", "94"))

def footer(summary):
    print(_c("┏" + "━" * 76 + "┓", "93"))
    for line in summary:
        print(_c("┃ ", "93") + line.ljust(74) + _c(" ┃", "93"))
    print(_c("┗" + "━" * 76 + "┛", "93") + "\n")

def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def atomic_write_bytes(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=path.suffix)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try: os.unlink(tmp)
        except OSError: pass
        raise

def write_json(path, data):
    atomic_write_bytes(path, json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8"))
    return Path(path)

def safe_case_name(name):
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", name or "").strip("._")
    return cleaned or "case"

def case_path(case):
    p = CASE_DIR / safe_case_name(case)
    p.mkdir(parents=True, exist_ok=True)
    return p

def which(cmd):
    return shutil.which(cmd) is not None

def run(cmd, timeout=10, input_bytes=None, cwd=None, env=None):
    kw = {"input": input_bytes} if input_bytes is not None else {"stdin": subprocess.DEVNULL}
    run_env = dict(os.environ if env is None else env)
    run_env.setdefault("GIT_TERMINAL_PROMPT", "0")
    try:
        cp = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=cwd, env=run_env, **kw)
        return cp.returncode, cp.stdout, cp.stderr
    except subprocess.TimeoutExpired:
        return 124, b"", b"timeout"
    except Exception as e:
        return 1, b"", str(e).encode()

def _cache_path(key):
    return CACHE_DIR / f"{hashlib.sha256(key.encode()).hexdigest()}.json"

def cache_get(key):
    p = _cache_path(key)
    if not p.exists(): return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        ts = dt.datetime.fromisoformat(data["cached_at"])
        if (dt.datetime.now(dt.timezone.utc) - ts).total_seconds() > CACHE_TTL_SECONDS: return None
        return data["value"]
    except Exception:
        return None

def cache_put(key, value):
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(_cache_path(key),
                           json.dumps({"cached_at": now_iso(), "value": value}, ensure_ascii=False).encode("utf-8"))
    except OSError:
        pass

def require_authorized_use():
    CASE_DIR.mkdir(parents=True, exist_ok=True)
    if ACK_FILE.exists():
        try:
            data = json.loads(ACK_FILE.read_text(encoding="utf-8"))
            if data.get("acknowledged_utc"): return data
        except Exception:
            pass
    section("AUTHORIZED-USE ACKNOWLEDGMENT")
    print("This tool is for investigating your OWN devices/accounts, or cases\n"
          "where you have explicit lawful authorization.\n"
          "Unauthorized use may violate computer-misuse and privacy laws.\n")
    print(_c("  By typing 'I AGREE' you confirm:\n", "93"))
    print("    1. You are the victim, or you have written authorization.")
    print("    2. You will not use this to harass, stalk, or dox anyone.")
    print("    3. You understand evidence must be collected lawfully.")
    print("    4. You will hand off to law enforcement, not confront.\n")
    if input(_c("Type 'I AGREE' to continue: ", "93")).strip() != "I AGREE":
        print(_c("Not acknowledged. Exiting.", "91")); raise SystemExit(1)
    record = {"acknowledged_utc": now_iso(), "hostname": socket.gethostname(),
              "platform": platform.platform(), "python": sys.version.split()[0],
              "user": os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"}
    write_json(ACK_FILE, record)
    print(_c(f"\nRecorded at {ACK_FILE}\n", "92"))
    return record

def prompt_case_name():
    section("CASE SELECTION")
    existing = []
    if CASE_DIR.exists():
        for p in CASE_DIR.iterdir():
            if p.is_dir() and not p.name.startswith("."):
                existing.append(p.name)
    if existing:
        print("  Existing cases:")
        for name in sorted(existing):
            marker = ""
            try:
                active = ACTIVE_CASE_FILE.read_text(encoding="utf-8").strip()
                if active == name: marker = _c("  [active]", "92")
            except OSError: pass
            print(f"    • {name}{marker}")
        print()
    active = None
    try: active = ACTIVE_CASE_FILE.read_text(encoding="utf-8").strip()
    except OSError: pass
    default_hint = f" [{active}]" if active else ""
    while True:
        raw = input(_c(f"Case file name{default_hint}: ", "96")).strip()
        if not raw and active: return active
        if not raw:
            print(_c("  Case name cannot be empty.", "91")); continue
        cleaned = safe_case_name(raw)
        if cleaned != raw: print(_c(f"  Sanitized to: {cleaned}", "93"))
        p = CASE_DIR / cleaned
        p.mkdir(parents=True, exist_ok=True)
        if not (p / ".initialized").exists():
            (p / ".initialized").write_text(now_iso(), encoding="utf-8")
        ACTIVE_CASE_FILE.write_text(cleaned, encoding="utf-8")
        print(_c(f"  Active case: {cleaned}", "92"))
        return cleaned

def _chain_path(case):
    return case_path(case) / "timeline.json"

def _canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

def add_case_event(case, event_type, details):
    if not case: return None
    p = _chain_path(case)
    events = []
    if p.exists():
        try:
            events = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(events, list): events = []
        except Exception:
            events = []
    prev = events[-1]["self_hash"] if events else CHAIN_GENESIS
    payload = {"timestamp_utc": now_iso(), "type": event_type, "details": details, "prev_hash": prev}
    payload["self_hash"] = sha256_bytes(_canonical(payload))
    events.append(payload)
    write_json(p, events)
    return p

def verify_chain(case):
    p = _chain_path(case)
    if not p.exists(): return {"ok": False, "reason": "no timeline"}
    try:
        events = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        return {"ok": False, "reason": f"unreadable: {e}"}
    prev = CHAIN_GENESIS
    for i, ev in enumerate(events):
        body = {k: ev[k] for k in ("timestamp_utc","type","details","prev_hash")}
        if body["prev_hash"] != prev:
            return {"ok": False, "broken_at": i, "reason": "prev_hash mismatch"}
        if sha256_bytes(_canonical(body)) != ev["self_hash"]:
            return {"ok": False, "broken_at": i, "reason": "self_hash mismatch"}
        prev = ev["self_hash"]
    return {"ok": True, "events": len(events), "head": prev}

def _is_private_host(host):
    host = (host or "").lower().strip("[]").rstrip(".")
    if not host: return True
    if host in ("localhost", "0.0.0.0", "::", "::1"): return True
    if host.endswith((".local", ".internal", ".lan", ".localhost", ".home.arpa")): return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_unspecified or ip.is_multicast)

class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urllib.parse.urlparse(urllib.parse.urljoin(req.full_url, newurl)).hostname or ""
        if _is_private_host(host):
            raise urllib.error.URLError("redirect into private network blocked")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _flatten_cert_name(name_tuple):
    parts = []
    for rdn in name_tuple or ():
        for k, v in rdn: parts.append(f"{k}={v}")
    return ", ".join(parts)

def _decode_der(der):
    try:
        fd, tmp = tempfile.mkstemp(suffix=".pem")
        os.close(fd)
        try:
            Path(tmp).write_text(ssl.DER_cert_to_PEM_cert(der))
            return ssl._ssl._test_decode_cert(tmp)
        finally:
            try: os.unlink(tmp)
            except OSError: pass
    except Exception:
        return {}

def _tls_cert_info(host, port=443):
    out = {"ok": False, "host": host, "port": port}
    def handshake(ctx):
        with socket.create_connection((host, port), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                info = {"cert": s.getpeercert(), "der": s.getpeercert(binary_form=True),
                        "cipher": s.cipher(), "version": s.version()}
                try: info["compression"] = s.compression()
                except Exception: info["compression"] = None
                try: info["alpn"] = s.selected_alpn_protocol()
                except Exception: info["alpn"] = None
                return info
    info = None
    try:
        info = handshake(ssl.create_default_context())
        out["verified"] = True
    except ssl.SSLCertVerificationError as e:
        out["verified"] = False
        out["verify_error"] = str(e)
    except ssl.SSLError as e:
        out["error"] = f"SSL: {e}"; return out
    except socket.timeout:
        out["error"] = "timeout"; return out
    except Exception as e:
        out["error"] = str(e); return out
    if info is None:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            info = handshake(ctx)
        except Exception as e:
            out["error"] = f"SSL: {out.get('verify_error')} / {e}"; return out
    cert = info["cert"] or _decode_der(info["der"])
    cipher = info["cipher"]
    out.update({"ok": True, "version": info["version"],
                "cipher": cipher[0] if cipher else None,
                "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
                "subject": _flatten_cert_name(cert.get("subject", ())),
                "issuer": _flatten_cert_name(cert.get("issuer", ())),
                "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"),
                "san": [x[1] for x in cert.get("subjectAltName", ())],
                "sha256_fingerprint": hashlib.sha256(info["der"] or b"").hexdigest(),
                "compression": info["compression"], "alpn": info["alpn"]})
    return out

def _cert_expiry_state(tls):
    not_after = tls.get("not_after")
    if not not_after: return "unknown"
    try:
        exp = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), dt.timezone.utc)
    except Exception:
        return "unknown"
    now = dt.datetime.now(dt.timezone.utc)
    if exp < now: return "expired"
    if (exp - now).days < 14: return "expiring-soon"
    return "valid"

def _build_opener():
    return urllib.request.build_opener(_SafeRedirect(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def _resolve_chain(host, max_hops=MAX_REDIRECTS):
    chain, seen = [], set()
    url = host if host.startswith("http") else f"https://{host}/"
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"}
    for _ in range(max_hops):
        if url in seen:
            chain.append({"url": url, "blocked": "redirect-loop"}); return chain
        seen.add(url)
        status, loc = None, None
        try:
            with opener.open(urllib.request.Request(url, headers=headers, method="GET"), timeout=12) as r:
                status, loc = r.status, r.headers.get("Location")
        except urllib.error.HTTPError as e:
            status = e.code
            loc = e.headers.get("Location") if e.headers else None
        except Exception as e:
            chain.append({"url": url, "error": str(e)}); return chain
        chain.append({"url": url, "status": status, "location": loc})
        if not loc or status not in (301, 302, 303, 307, 308):
            return chain
        nxt = urllib.parse.urljoin(url, loc)
        pu = urllib.parse.urlparse(nxt)
        if pu.scheme not in ("http", "https"):
            chain.append({"url": nxt, "blocked": "non-http-scheme"}); return chain
        if _is_private_host(pu.hostname or ""):
            chain.append({"url": nxt, "blocked": "would-enter-private-network"}); return chain
        url = nxt
    chain.append({"note": f"max_hops ({max_hops}) reached"})
    return chain

def _decode_body(body, content_type):
    m = re.search(r"charset=([\w-]+)", content_type or "", re.IGNORECASE)
    if m:
        try: return body.decode(m.group(1), "replace")
        except LookupError: pass
    return body.decode("utf-8", "replace")

def _fetch_page(url, user_agent):
    out = {"url": url, "ua_kind": "browser" if user_agent == BROWSER_UA else "generic"}
    opener = _build_opener()
    def absorb(r, body):
        out.update({"status": getattr(r, "status", None) or r.code, "final_url": r.geturl(),
                    "headers": dict(r.headers.items()) if r.headers else {},
                    "content_type": r.headers.get("Content-Type") if r.headers else None,
                    "server": r.headers.get("Server") if r.headers else None,
                    "set_cookie_count": len(r.headers.get_all("Set-Cookie") or []) if r.headers else 0,
                    "body_sha256": sha256_bytes(body), "body_size": len(body),
                    "body_preview": body[:MAX_HTML_PREVIEW].decode("utf-8", "replace"),
                    "_body": _decode_body(body, r.headers.get("Content-Type") if r.headers else None)})
    try:
        req = urllib.request.Request(url, headers={"User-Agent": user_agent,
            "Accept-Language": "en-US,en;q=0.9",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}, method="GET")
        with opener.open(req, timeout=15) as r:
            absorb(r, r.read(MAX_BODY_BYTES))
    except urllib.error.HTTPError as e:
        try: body = e.read(MAX_BODY_BYTES)
        except Exception: body = b""
        absorb(e, body)
    except Exception as e:
        out["error"] = str(e)
    return out

def _extract_html_signals(html_text):
    out = {"forms": [], "scripts": [], "iframes": [], "meta_refresh": [],
           "external_links": 0, "password_field": False, "img_count": 0,
           "title": None, "generator": None, "hidden_inputs": 0,
           "onclick_handlers": 0, "favicon": None, "has_csp": False,
           "has_hsts": False, "lang": None, "base_href": None,
           "inline_js_bytes": 0, "external_scripts": 0}
    m = re.search(r"<title[^>]*>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    if m: out["title"] = html.unescape(m.group(1)).strip()[:300]
    g = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html_text, re.IGNORECASE)
    if g: out["generator"] = g.group(1)[:200]
    lang = re.search(r'<html[^>]+lang=["\']([^"\']+)', html_text, re.IGNORECASE)
    if lang: out["lang"] = lang.group(1)[:20]
    base = re.search(r'<base[^>]+href=["\']([^"\']+)', html_text, re.IGNORECASE)
    if base: out["base_href"] = base.group(1)[:300]
    fav = re.search(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]+href=["\']([^"\']+)', html_text, re.IGNORECASE)
    if fav: out["favicon"] = fav.group(1)[:300]
    for f in re.finditer(r"<form\b[^>]*>(.*?)</form>", html_text, re.IGNORECASE | re.DOTALL):
        tag = f.group(0)[:3000]
        action = re.search(r'action=["\']([^"\']*)["\']', tag, re.IGNORECASE)
        method = re.search(r'method=["\']([^"\']*)["\']', tag, re.IGNORECASE)
        has_pw = bool(re.search(r'type=["\']password["\']', tag, re.IGNORECASE))
        hidden = len(re.findall(r'type=["\']hidden["\']', tag, re.IGNORECASE))
        out["hidden_inputs"] += hidden
        out["forms"].append({"action": action.group(1) if action else None,
                             "method": (method.group(1) if method else "get").lower(),
                             "has_password": has_pw, "hidden_fields": hidden})
        if has_pw: out["password_field"] = True
    for s in re.finditer(r'<script[^>]*src=["\']([^"\']+)["\']', html_text, re.IGNORECASE):
        out["scripts"].append(s.group(1)[:300]); out["external_scripts"] += 1
    for s in re.finditer(r'<script\b[^>]*>(.*?)</script>', html_text, re.IGNORECASE | re.DOTALL):
        out["inline_js_bytes"] += len(s.group(1) or "")
    for s in re.finditer(r'<iframe[^>]+src=["\']([^"\']+)["\']', html_text, re.IGNORECASE):
        out["iframes"].append(s.group(1)[:300])
    for s in re.finditer(r'<meta[^>]+http-equiv=["\']refresh["\'][^>]*>', html_text, re.IGNORECASE):
        out["meta_refresh"].append(s.group(0)[:300])
    out["img_count"] = len(re.findall(r"<img\b", html_text, re.IGNORECASE))
    out["onclick_handlers"] = len(re.findall(r"on(?:click|load|error)\s*=", html_text, re.IGNORECASE))
    return out

def _levenshtein(a, b):
    if a == b: return 0
    if not a or not b: return max(len(a), len(b))
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j-1] + 1, prev[j-1] + (ca != cb)))
        prev = cur
    return prev[-1]

_KB_NEIGHBORS = {}
for _row in ("qwertyuiop","asdfghjkl","zxcvbnm"):
    for _i, _ch in enumerate(_row):
        neighbors = []
        if _i > 0: neighbors.append(_row[_i-1])
        if _i < len(_row)-1: neighbors.append(_row[_i+1])
        _KB_NEIGHBORS[_ch] = neighbors
del _row

def _keyboard_swap_variants(brand):
    out = set()
    for i, ch in enumerate(brand):
        for nb in _KB_NEIGHBORS.get(ch, []):
            out.add(brand[:i] + nb + brand[i+1:])
    return out

def _lookalike_analysis(hostname):
    hits = []
    labels = hostname.lower().split(".")
    root = labels[-2] if len(labels) >= 2 else hostname
    if len(labels) >= 3 and labels[-2] in ("co", "com", "org", "net", "gov", "edu", "ac"):
        root = labels[-3]
    for brand in KNOWN_BRANDS:
        if len(brand) < 5: continue
        if brand in hostname and brand != root and not root.startswith(brand):
            hits.append(f"hostname contains '{brand}' but root domain is '{root}'")
        if _levenshtein(brand, root) == 1:
            hits.append(f"root domain '{root}' is one character from '{brand}'")
        if _levenshtein(brand, root) == 2 and len(root) > 5:
            hits.append(f"root domain '{root}' is two characters from '{brand}'")
        if root in _keyboard_swap_variants(brand):
            hits.append(f"root domain '{root}' is a keyboard-swap of '{brand}'")
        if brand in root and root != brand and len(brand) >= 4:
            hits.append(f"root domain '{root}' embeds brand '{brand}'")
    return hits

def _lookup_feeds_local(hostname, full_url):
    out = {"note": "self-powered mode: no external feeds contacted"}
    try:
        addrs = socket.getaddrinfo(hostname, None)
        out["ip_count"] = len({a[4][0] for a in addrs})
    except Exception as e:
        out["dns_error"] = str(e)
    try:
        out["whois_like"] = _whois_lookup(hostname)
    except Exception as e:
        out["whois_error"] = str(e)
    return out

_WHOIS_KEYS = {"registrar", "registrar url", "creation date", "created", "updated date", "expiry date",
               "registry expiry date", "name server", "nserver", "registrant organization",
               "registrant country", "org", "orgname", "organization", "organisation", "netname",
               "country", "cidr", "inetnum", "netrange", "descr", "status", "domain status"}

def _raw_whois(query, server="whois.iana.org", depth=0):
    try:
        with socket.create_connection((server, 43), timeout=10) as s:
            s.sendall((query + "\r\n").encode())
            chunks = []
            while True:
                d = s.recv(4096)
                if not d: break
                chunks.append(d)
        text = b"".join(chunks).decode("utf-8", "replace")
    except Exception:
        return ""
    if depth < 3:
        m = re.search(r"^(?:refer|whois|registrar whois server):\s*(?:whois://)?(\S+)", text, re.IGNORECASE | re.MULTILINE)
        if m and m.group(1).lower().rstrip("/") != server:
            deeper = _raw_whois(query, m.group(1).rstrip("/"), depth + 1)
            return deeper or text
    return text

def _parse_whois(text):
    out = {}
    for line in text.splitlines():
        if ":" not in line or line.lstrip().startswith(("%", "#", ">")): continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k in _WHOIS_KEYS and v:
            bucket = out.setdefault(k, [])
            if v not in bucket and len(bucket) < 8: bucket.append(v)
    return out

def _whois_lookup(domain):
    text = ""
    exe = shutil.which("whois")
    if exe:
        rc, stdout, _ = run([exe, domain], timeout=20)
        if rc == 0 and stdout: text = stdout.decode("utf-8", "replace")
    if not text: text = _raw_whois(domain)
    return _parse_whois(text) or {"note": "no whois data obtained"}

def _match_phishing_keywords(url, hostname):
    hits = []
    target = ((url or "") + " " + (hostname or "")).lower()
    for locale, kws in PHISHING_KEYWORDS.items():
        for kw in kws:
            if kw.lower() in target:
                hits.append({"locale": locale, "keyword": kw}); break
    return hits

def _score_link(hostname, url, tls, chain, feed_hits, html_signals, lookalikes, findings, phishing_hits):
    cats = {"reputation":0,"tls":0,"infrastructure":0,"content":0,"pattern":0,"lookalike":0}
    reasons = []
    if tls and tls.get("ok"):
        st = _cert_expiry_state(tls)
        if tls.get("verified") is False:
            cats["tls"] += 20; reasons.append("certificate failed verification: " + str(tls.get("verify_error", ""))[:80])
        if st == "expired": cats["tls"] += 30; reasons.append("certificate expired")
        elif st == "expiring-soon": cats["tls"] += 5; reasons.append("certificate expiring within 14 days")
        if not tls.get("san"): cats["tls"] += 5; reasons.append("certificate has no SANs")
        if "let's encrypt" in (tls.get("issuer") or "").lower():
            cats["tls"] += 2; reasons.append("Let's Encrypt certificate")
        if tls.get("cipher_bits") and tls["cipher_bits"] < 128:
            cats["tls"] += 15; reasons.append(f"weak TLS cipher bits ({tls['cipher_bits']})")
    elif tls and tls.get("error"):
        cats["tls"] += 25; reasons.append(f"TLS handshake failed: {tls['error'][:80]}")
    if re.search(r"\d+\.\d+\.\d+\.\d+", hostname): cats["infrastructure"] += 25; reasons.append("raw IPv4 in hostname")
    if hostname.startswith("xn--") or ".xn--" in hostname: cats["infrastructure"] += 20; reasons.append("punycode hostname")
    if len(hostname) > 60: cats["infrastructure"] += 8; reasons.append("unusually long hostname")
    if hostname.count(".") > 4: cats["infrastructure"] += 6; reasons.append("excessive subdomain depth")
    if hostname.rsplit(".", 1)[-1].lower() in SUSPICIOUS_TLDS:
        cats["pattern"] += 12; reasons.append(f"suspicious TLD .{hostname.rsplit('.',1)[-1].lower()}")
    for hit in phishing_hits:
        cats["pattern"] += 5; reasons.append(f"phishing keyword ({hit['locale']}): '{hit['keyword']}'")
    if chain and len(chain) > 3:
        cats["infrastructure"] += 8; reasons.append(f"long redirect chain ({len(chain)-1} hops)")
    for hop in chain or []:
        if hop.get("blocked"): cats["infrastructure"] += 15; reasons.append(f"redirect blocked: {hop['blocked']}")
    if html_signals:
        if html_signals.get("password_field"): cats["content"] += 10; reasons.append("page has a password field")
        for form in html_signals.get("forms", []):
            act = (form.get("action") or "").lower()
            if act and "://" in act:
                ah = urllib.parse.urlparse(act).hostname or ""
                if ah and ah.lower() != hostname.lower():
                    cats["content"] += 18; reasons.append(f"form posts to third-party host '{ah}'")
        if html_signals.get("iframes"): cats["content"] += 4; reasons.append(f"{len(html_signals['iframes'])} iframe(s)")
        if html_signals.get("hidden_inputs",0) > 5: cats["content"] += 6; reasons.append(f"many hidden inputs ({html_signals['hidden_inputs']})")
        if html_signals.get("meta_refresh"): cats["content"] += 5; reasons.append("meta-refresh redirect present")
    if lookalikes:
        cats["lookalike"] += 22 * len(lookalikes); reasons.extend(lookalikes)
    for f in findings or []:
        cats["pattern"] += 3; reasons.append(f)
    total = sum(cats.values())
    if total >= 80: verdict, conf = "HIGH_RISK","high"
    elif total >= 50: verdict, conf = "SUSPICIOUS","medium"
    elif total >= 20: verdict, conf = "CAUTION","low"
    else: verdict, conf = "LOW_RISK","low"
    return {"score": total, "verdict": verdict, "confidence": conf, "categories": cats, "reasons": reasons}

def _deep_fingerprint(base_url, hostname):
    out = {"robots":None,"sitemap":None,"wp_login":None,"server_header":None,"cms_hints":[],"well_known":None}
    for path in ("/robots.txt","/sitemap.xml","/wp-login.php","/admin/",
                 "/.well-known/security.txt","/.git/HEAD"):
        try:
            req = urllib.request.Request(base_url.rstrip("/") + path, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=8) as r:
                body = r.read(50000)
                if path == "/robots.txt": out["robots"] = {"status": r.status, "preview": body[:1200].decode("utf-8","replace")}
                elif path == "/sitemap.xml": out["sitemap"] = {"status": r.status, "preview": body[:800].decode("utf-8","replace")}
                elif path == "/wp-login.php": out["wp_login"] = {"status": r.status}
                elif path == "/.well-known/security.txt": out["well_known"] = {"status": r.status, "preview": body[:400].decode("utf-8","replace")}
                elif path == "/.git/HEAD": out["git_exposed"] = {"status": r.status, "preview": body[:100].decode("utf-8","replace")}
        except urllib.error.HTTPError as e:
            if path == "/wp-login.php": out["wp_login"] = {"status": e.code}
        except Exception:
            continue
    if out.get("wp_login") and out["wp_login"].get("status") == 200: out["cms_hints"].append("WordPress")
    if out.get("robots"):
        prev = out["robots"].get("preview","").lower()
        for cms in ("wordpress","joomla","drupal","shopify","magento","ghost"):
            if cms in prev: out["cms_hints"].append(cms)
    if out.get("git_exposed"): out["cms_hints"].append("exposed .git")
    return out

def investigate_link(args):
    raw = args.url.strip()
    if not raw: raise SystemExit("Provide a URL.")
    candidate = raw if "://" in raw else "https://" + raw
    u = urllib.parse.urlparse(candidate)
    if u.scheme not in ("http","https"): raise SystemExit(f"Refusing non-HTTP scheme: {u.scheme}")
    host = (u.hostname or "").lower()
    if not host: raise SystemExit("Could not parse hostname.")
    if _is_private_host(host): raise SystemExit(f"Refusing private/loopback host: {host}")
    report = {"input": raw, "url": candidate, "hostname": host, "scheme": u.scheme,
              "path": u.path, "query": u.query, "checked_utc": now_iso(), "verdict": None,
              "redirect_chain": [], "tls": {}, "dns": {}, "feed_lookups": {},
              "cloaking_detection": {}, "html_signals": {}, "lookalikes": [],
              "phishing_keyword_hits": [], "url_heuristics": [], "deep_fingerprint": None,
              "html_snapshot": None, "score_breakdown": {}}
    try:
        addrs = sorted({x[4][0] for x in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
        report["dns"]["addresses"] = addrs
    except socket.gaierror as e: report["dns"]["error"] = str(e)
    if u.scheme == "https": report["tls"] = _tls_cert_info(host)
    report["redirect_chain"] = _resolve_chain(candidate)
    generic = _fetch_page(candidate, "Mozilla/5.0 (compatible; GenericBot/1.0)")
    browser = _fetch_page(candidate, BROWSER_UA)
    cloaking = {"generic_body_sha256": generic.get("body_sha256"),
                "browser_body_sha256": browser.get("body_sha256"),
                "same_body": generic.get("body_sha256") == browser.get("body_sha256"),
                "generic_status": generic.get("status"), "browser_status": browser.get("status")}
    gs, bs = generic.get("body_size") or 0, browser.get("body_size") or 0
    diverged = generic.get("status") != browser.get("status") or (max(gs, bs) > 0 and abs(gs - bs) / max(gs, bs) > 0.3)
    if not cloaking["same_body"] and cloaking["generic_body_sha256"] and cloaking["browser_body_sha256"] and diverged:
        cloaking["note"] = "possible cloaking"; report["url_heuristics"].append("possible cloaking")
    report["cloaking_detection"] = cloaking
    html_body = browser.get("_body") or generic.get("_body") or ""
    if html_body: report["html_signals"] = _extract_html_signals(html_body)
    report["lookalikes"] = _lookalike_analysis(host)
    report["phishing_keyword_hits"] = _match_phishing_keywords(candidate, host)
    report["feed_lookups"] = _lookup_feeds_local(host, candidate)
    if getattr(args, "deep", False):
        report["deep_fingerprint"] = _deep_fingerprint(f"{u.scheme}://{u.netloc}", host)
    if "@" in u.netloc: report["url_heuristics"].append("URL contains user-info")
    if len(candidate) > 180: report["url_heuristics"].append("unusually long URL")
    if u.scheme != "https": report["url_heuristics"].append("no HTTPS")
    if u.port and u.port not in (80,443): report["url_heuristics"].append(f"non-standard port {u.port}")
    report["score_breakdown"] = _score_link(host, candidate, report["tls"], report["redirect_chain"],
        report["feed_lookups"], report["html_signals"], report["lookalikes"],
        report["url_heuristics"], report["phishing_keyword_hits"])
    report["verdict"] = report["score_breakdown"]["verdict"]
    report["confidence"] = report["score_breakdown"]["confidence"]
    if getattr(args, "case", None):
        cp = case_path(args.case)
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        out = cp / f"link_{stamp}.json"
        if browser and browser.get("_body"):
            sp = cp / f"link_{stamp}_snapshot.html"
            atomic_write_bytes(sp, browser["_body"].encode("utf-8","replace"))
            report["html_snapshot"] = str(sp); report["html_snapshot_sha256"] = sha256_file(sp)
        write_json(out, report)
        add_case_event(args.case, "link_investigation",
                       {"url": candidate, "verdict": report["verdict"],
                        "score": report["score_breakdown"]["score"],
                        "confidence": report.get("confidence"), "report": str(out)})
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))

def _investigate_link_silent(args):
    raw = args.url.strip()
    candidate = raw if "://" in raw else "https://" + raw
    u = urllib.parse.urlparse(candidate)
    if u.scheme not in ("http","https"): raise SystemExit(f"Refusing non-HTTP scheme: {u.scheme}")
    host = (u.hostname or "").lower()
    if not host: raise SystemExit("Could not parse hostname.")
    if _is_private_host(host): raise SystemExit(f"Refusing private/loopback host: {host}")
    report = {"url": candidate, "hostname": host, "verdict": None, "redirect_chain": [],
              "tls": {}, "dns": {}, "feed_lookups": {}, "html_signals": {},
              "lookalikes": [], "phishing_keyword_hits": [], "url_heuristics": [],
              "deep_fingerprint": None, "score_breakdown": {}}
    try:
        report["dns"]["addresses"] = sorted({x[4][0] for x in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    except socket.gaierror as e: report["dns"]["error"] = str(e)
    if u.scheme == "https": report["tls"] = _tls_cert_info(host)
    report["redirect_chain"] = _resolve_chain(candidate)
    generic = _fetch_page(candidate, "Mozilla/5.0 (compatible; GenericBot/1.0)")
    browser = _fetch_page(candidate, BROWSER_UA)
    html_body = browser.get("_body") or generic.get("_body") or ""
    if html_body: report["html_signals"] = _extract_html_signals(html_body)
    report["lookalikes"] = _lookalike_analysis(host)
    report["phishing_keyword_hits"] = _match_phishing_keywords(candidate, host)
    report["feed_lookups"] = _lookup_feeds_local(host, candidate)
    if getattr(args, "deep", False):
        report["deep_fingerprint"] = _deep_fingerprint(f"{u.scheme}://{u.netloc}", host)
    if "@" in u.netloc: report["url_heuristics"].append("URL contains user-info")
    if len(candidate) > 180: report["url_heuristics"].append("unusually long URL")
    if u.scheme != "https": report["url_heuristics"].append("no HTTPS")
    report["score_breakdown"] = _score_link(host, candidate, report["tls"], report["redirect_chain"],
        report["feed_lookups"], report["html_signals"], report["lookalikes"],
        report["url_heuristics"], report["phishing_keyword_hits"])
    report["verdict"] = report["score_breakdown"]["verdict"]
    report["confidence"] = report["score_breakdown"]["confidence"]
    return report

def link_batch(args):
    input_path = Path(args.input).expanduser()
    if not input_path.is_file(): raise SystemExit(f"File not found: {input_path}")
    urls = [ln.strip() for ln in input_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")]
    if not urls: raise SystemExit("No URLs in file.")
    section(f"BATCH LINK SCAN — {len(urls)} URL(s)")
    results = []
    for i, raw in enumerate(urls, 1):
        print(f"  [{i}/{len(urls)}] {raw}", file=sys.stderr)
        try:
            ns = argparse.Namespace(url=raw, case=None, deep=args.deep, no_cache=args.no_cache)
            tmp = _investigate_link_silent(ns)
            results.append({"url": raw, "verdict": tmp["verdict"],
                            "score": tmp["score_breakdown"]["score"],
                            "confidence": tmp.get("confidence"),
                            "reasons": tmp["score_breakdown"]["reasons"],
                            "categories": tmp["score_breakdown"]["categories"],
                            "hostname": tmp["hostname"],
                            "sha256_of_report": sha256_bytes(json.dumps(tmp, sort_keys=True, default=str).encode())})
        except SystemExit as e: results.append({"url": raw, "error": str(e)})
        except Exception as e: results.append({"url": raw, "error": str(e)})
    ranked = sorted(results, key=lambda x: x.get("score", -1), reverse=True)
    summary = {"checked_utc": now_iso(), "input_file": str(input_path.resolve()),
               "url_count": len(urls), "results": ranked}
    print(json.dumps(summary, indent=2, ensure_ascii=False, default=str))
    if args.case:
        cp = case_path(args.case)
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        write_json(cp / f"link_batch_{stamp}.json", summary)
        csv_path = cp / f"link_batch_{stamp}.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["rank","url","hostname","verdict","score","confidence","top_reason","sha256_of_report"])
            for i, r in enumerate(ranked, 1):
                top = r.get("reasons",[""])[0] if r.get("reasons") else ""
                w.writerow([i, r.get("url"), r.get("hostname",""),
                            r.get("verdict", r.get("error","")), r.get("score",""),
                            r.get("confidence",""), top, r.get("sha256_of_report","")])
        add_case_event(args.case, "link_batch",
                       {"input": str(input_path), "count": len(urls),
                        "high_risk": sum(1 for r in ranked if r.get("verdict")=="HIGH_RISK"),
                        "suspicious": sum(1 for r in ranked if r.get("verdict")=="SUSPICIOUS"),
                        "csv": str(csv_path)})
        print(f"\nCSV: {csv_path}")

def ip_recon(args):
    ip = args.ip.strip()
    try: ip = str(ipaddress.ip_address(ip))
    except ValueError: raise SystemExit("Provide an IPv4 or IPv6 address.")
    if _is_private_host(ip): raise SystemExit(f"Refusing private/loopback address: {ip}")
    report = {"ip": ip, "checked_utc": now_iso(), "sources": {}, "rdap": {}, "threat_reputation": {}}
    report["sources"]["local_dns"] = {}
    try: report["reverse_dns"] = socket.gethostbyaddr(ip)[0]
    except Exception as e: report["reverse_dns"] = {"error": str(e)}
    report["whois"] = _whois_lookup(ip)
    report["caveats"] = ["Geolocation reflects the *server/network* registered location, not a person's live position.",
                         "VPN, Tor, CGNAT, and mobile carriers make IP geolocation approximate or misleading.",
                         "Useful for attribution to a hosting provider / ISP for lawful process, not for stalking."]
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case:
        write_json(case_path(args.case) / f"ip_recon_{ip.replace(':','_')}.json", report)
        add_case_event(args.case, "ip_recon", {"ip": ip})

def phone_recon(args):
    raw = args.phone.strip()
    digits = re.sub(r"[^\d]", "", raw)
    if not digits: raise SystemExit("Provide a phone number.")
    e164 = "+" + digits
    country = None; cc_len = 0
    for length in (3, 2, 1):
        if digits[:length] in PHONE_CARRIERS:
            country = PHONE_CARRIERS[digits[:length]]; cc_len = length; break
    subscriber = digits[cc_len:] if cc_len else digits
    national = (f"+{digits[:cc_len]} {subscriber}" if cc_len else e164)
    report = {"input": raw, "e164": e164, "country": country,
              "country_code": digits[:cc_len] if cc_len else None,
              "national_format": national, "subscriber_digits": len(subscriber),
              "checked_utc": now_iso(), "carrier_lookup": {"country": country, "source": "local prefix table"},
              "spam_report_links": [{"name":"Truecaller","url":"https://www.truecaller.com/"},
                                    {"name":"Should I Answer?","url":"https://www.shouldianswer.net/"},
                                    {"name":"National spam registry","url":"https://www.google.com/search?q=report+spam+number+site%3Agov"}],
              "caveats": ["Carrier attribution from a phone prefix is approximate.",
                          "Do NOT call or message the number.", "Report the number. Do not engage it."]}
    cc = digits[:cc_len] if cc_len else ""
    actions = {"880":["Bangladesh: report to BTRC at info@btrc.gov.bd or 999","Bangladesh: forward SMS to 26969"],
               "91":["India: report to TRAI DND (1909) and cybercrime.gov.in (1930)"],
               "92":["Pakistan: report to PTA at complaint.pta.gov.pk"],
               "1":["US: forward SMS to 7726 (SPAM)"],"44":["UK: forward SMS to 7726 (free)"],
               "61":["Australia: report to Scamwatch (scamwatch.gov.au)"],
               "234":["Nigeria: report to NCC (622) or EFCC"]}
    report["action_plan"] = actions.get(cc, ["Report to your national telecom regulator and the local cybercrime unit.",
                                            "Forward SMS spam to your carrier's short code (7726 in many countries)."])
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case: add_case_event(args.case, "phone_recon", {"e164": e164, "country": country})

def _extract_dmarc(h):
    m = re.search(r"dmarc=(\w+)", h or "", re.IGNORECASE)
    return m.group(1).lower() if m else ""

def analyze_eml(args):
    p = Path(args.path).expanduser()
    if not p.is_file(): raise SystemExit(f"File not found: {p}")
    raw = p.read_bytes()
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    received = msg.get_all("Received") or []
    ip_re = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
    hops = [{"raw": str(l).strip()[:300], "ips": ip_re.findall(l)} for l in received]
    auth = {k: str(msg.get(k)) for k in ("Authentication-Results","Received-SPF","DKIM-Signature",
             "DomainKey-Signature","From","Reply-To","Return-Path","Message-ID","Date",
             "Subject","X-Mailer","X-Originating-IP") if msg.get(k)}
    domains = set()
    for key in ("From","Return-Path"):
        m = re.search(r"@([A-Za-z0-9.-]+)", str(msg.get(key) or ""))
        if m: domains.add(m.group(1).lower().strip(">"))
    result = {"file": str(p.resolve()), "sha256": sha256_file(p), "headers_of_interest": auth,
              "hop_count": len(hops), "hops": hops, "sender_domains": sorted(domains),
              "spf_present": "Received-SPF" in auth, "dkim_present": "DKIM-Signature" in auth,
              "dmarc_result": _extract_dmarc(auth.get("Authentication-Results","")),
              "warnings": [], "checked_utc": now_iso()}
    if not result["spf_present"]: result["warnings"].append("No SPF record observed")
    if not result["dkim_present"]: result["warnings"].append("No DKIM signature observed")
    if result["dmarc_result"] and result["dmarc_result"] != "pass":
        result["warnings"].append(f"DMARC result: {result['dmarc_result']}")
    from_dom = next(iter(domains), "")
    rt = str(msg.get("Reply-To") or "")
    if rt:
        m = re.search(r"@([A-Za-z0-9.-]+)", rt)
        if m and from_dom and m.group(1).lower() != from_dom:
            result["warnings"].append("Reply-To domain differs from From domain")
    if len(hops) > 8: result["warnings"].append(f"unusually long header chain ({len(hops)} hops)")
    print(json.dumps(result, indent=2, default=str))
    if args.case: add_case_event(args.case, "email_header_analysis", result)

def _pdf_metadata(p):
    try: data = p.read_bytes()[:2_000_000]
    except OSError as e: return {"error": str(e)}
    info = {}
    for key in (b"/Author",b"/Creator",b"/Producer",b"/Title",b"/CreationDate",
                b"/ModDate",b"/Subject",b"/Keywords"):
        idx = data.find(key)
        if idx != -1:
            m = re.search(rb"/" + key[1:] + rb"\s*\(([^)]{0,300})\)", data[idx:idx+400])
            if m:
                try: info[key.decode()] = m.group(1).decode("utf-8","replace")
                except Exception: info[key.decode()] = m.group(1).decode("latin-1","replace")
    if b"/JavaScript" in data or b"/JS" in data: info["_warning_javascript"] = "PDF contains JavaScript"
    if b"/OpenAction" in data: info["_warning_openaction"] = "PDF has /OpenAction"
    if b"/EmbeddedFile" in data: info["_warning_embedded_files"] = "PDF contains embedded files"
    return info or {"note": "no simple metadata found"}

def _ooxml_metadata(p):
    out = {}
    try:
        with zipfile.ZipFile(p) as z:
            for name in ("docProps/core.xml","docProps/app.xml"):
                if name in z.namelist():
                    root = ET.fromstring(z.read(name))
                    for el in root.iter():
                        if el.text and el.text.strip(): out[el.tag.split("}")[-1]] = el.text.strip()[:300]
            if any("vbaProject.bin" in n for n in z.namelist()): out["_warning_macros"] = "OOXML contains VBA macros"
            if any(n.startswith(("word/embeddings/","xl/embeddings/")) for n in z.namelist()):
                out["_warning_embedded"] = "OOXML contains embedded objects"
    except (zipfile.BadZipFile, ET.ParseError) as e:
        return {"error": str(e)}
    return out

def analyze_document(args):
    p = Path(args.path).expanduser()
    if not p.is_file(): raise SystemExit(f"File not found: {p}")
    result = {"file": str(p.resolve()), "size_bytes": p.stat().st_size, "sha256": sha256_file(p),
              "modified_utc": dt.datetime.fromtimestamp(p.stat().st_mtime, dt.timezone.utc).isoformat(),
              "checked_utc": now_iso()}
    suffix = p.suffix.lower()
    if suffix == ".pdf": result["pdf"] = _pdf_metadata(p)
    elif suffix in (".docx",".xlsx",".pptx",".odt",".ods",".odp"): result["ooxml"] = _ooxml_metadata(p)
    else: result["note"] = "Unsupported extension; filesystem metadata only."
    print(json.dumps(result, indent=2, default=str))
    if args.case: add_case_event(args.case, "document_metadata", result)

def _extract_exif(p):
    exif, gps, gps_raw, out = {}, {}, {}, {}
    try:
        from PIL import Image, ExifTags
        with Image.open(p) as im:
            out["format"] = im.format; out["image_size"] = im.size
            e = im.getexif()
            exif = {ExifTags.TAGS.get(k, str(k)): str(v)[:500] for k, v in e.items()}
            try:
                for k, v in e.get_ifd(0x8769).items():
                    exif.setdefault(ExifTags.TAGS.get(k, str(k)), str(v)[:500])
            except Exception: pass
            try: g = e.get_ifd(34853)
            except Exception: g = {}
            if g:
                gps_raw = dict(g)
                gps = {ExifTags.GPSTAGS.get(k, str(k)): str(v) for k, v in g.items()}
    except ImportError: out["pillow"] = "not installed"
    except Exception as e: out["exif_error"] = str(e)
    if exif: out["exif"] = exif
    if gps:
        out["gps_raw"] = gps
        c = _gps_to_decimal(gps_raw)
        if c: out["gps_decimal"] = c
    return out

def _rat(v):
    try: return float(v)
    except Exception:
        try: return float(v[0]) / float(v[1])
        except Exception: return None

def _gps_to_decimal(g):
    try:
        def conv(v):
            d, m, s = (_rat(x) for x in v)
            return d + m / 60 + s / 3600
        lat, lon = conv(g[2]), conv(g[4])
        if str(g.get(1, "N")).upper().startswith("S"): lat = -lat
        if str(g.get(3, "E")).upper().startswith("W"): lon = -lon
        return [round(lat, 6), round(lon, 6)]
    except Exception:
        return None

def _reverse_geocode(lat, lon):
    url = ("https://nominatim.openstreetmap.org/reverse?"
           + urllib.parse.urlencode({"lat": lat, "lon": lon, "format": "json"}))
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=12) as r:
            data = json.loads(r.read().decode())
        return {"display_name": data.get("display_name"), "address": data.get("address")}
    except Exception as e: return {"error": str(e)}

def analyze_metadata(args):
    p = Path(args.path).expanduser()
    if not p.is_file(): raise SystemExit(f"File not found: {p}")
    result = _extract_exif(p)
    result["file"] = str(p.resolve()); result["size_bytes"] = p.stat().st_size
    result["sha256"] = sha256_file(p)
    result["modified_utc"] = dt.datetime.fromtimestamp(p.stat().st_mtime, dt.timezone.utc).isoformat()
    result["checked_utc"] = now_iso()
    if result.get("gps_decimal") and getattr(args, "geocode", False):
        result["geocode"] = _reverse_geocode(*result["gps_decimal"])
    print(json.dumps(result, indent=2, default=str))
    if args.case: add_case_event(args.case, "metadata_analysis", result)

def batch_exif(args):
    root = Path(args.path).expanduser()
    if not root.is_dir(): raise SystemExit(f"Not a directory: {root}")
    exts = {".jpg",".jpeg",".png",".tif",".tiff",".heic",".webp"}
    results, gps_clusters = [], collections.defaultdict(list)
    section(f"BATCH EXIF SCAN — {root}")
    for p in root.rglob("*"):
        if p.suffix.lower() not in exts or not p.is_file(): continue
        try:
            exif = _extract_exif(p)
            entry = {"path": str(p.resolve()), "size_bytes": p.stat().st_size,
                     "sha256": sha256_file(p),
                     "modified_utc": dt.datetime.fromtimestamp(p.stat().st_mtime, dt.timezone.utc).isoformat(),
                     "exif": exif.get("exif", {}), "gps_decimal": exif.get("gps_decimal")}
            results.append(entry)
            if exif.get("gps_decimal"):
                key = f"{exif['gps_decimal'][0]:.2f},{exif['gps_decimal'][1]:.2f}"
                gps_clusters[key].append(entry["path"])
        except Exception:
            continue
    if getattr(args, "geocode", False):
        for entry in results:
            if entry.get("gps_decimal"):
                entry["geocode"] = _reverse_geocode(*entry["gps_decimal"])
    out = {"root": str(root.resolve()), "images_scanned": len(results),
           "gps_clusters": {k: {"count": len(v), "paths": v[:20]} for k, v in gps_clusters.items()},
           "images": results, "checked_utc": now_iso(),
           "warning": "GPS is only present if the camera saved it. Missing GPS != safe."}
    if args.case:
        cp = case_path(args.case)
        write_json(cp / "batch_exif.json", out)
        if results:
            csv_path = cp / "batch_exif.csv"
            with csv_path.open("w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["path","sha256","size_bytes","modified_utc","gps_lat","gps_lon","make","model","datetime"])
                for r in results:
                    ex = r.get("exif") or {}; g = r.get("gps_decimal") or [None, None]
                    w.writerow([r["path"], r["sha256"], r["size_bytes"], r["modified_utc"],
                                g[0], g[1], ex.get("Make") or ex.get("Image Make",""),
                                ex.get("Model") or ex.get("Image Model",""),
                                ex.get("DateTime") or ex.get("Image DateTime","")])
            out["csv"] = str(csv_path)
        add_case_event(args.case, "batch_exif", {"root": str(root), "images": len(results), "clusters": len(gps_clusters)})
    print(json.dumps(out, indent=2, default=str))

WHATSAPP_LINE = re.compile(r"^\[?(\d{1,2}/\d{1,2}/\d{2,4}),?\s+(\d{1,2}:\d{2}(?::\d{2})?\s?(?:[APap][Mm])?)\]?\s*[-–]?\s*([^:]+):\s(.*)$")
WHATSAPP_LINE_ALT = re.compile(r"^\[?(\d{4}-\d{2}-\d{2})[, ]+(\d{1,2}:\d{2}(?::\d{2})?)\]?\s*[-–]?\s*([^:]+):\s(.*)$")

def _parse_whatsapp_date(d1, d2):
    for fmt in ("%d/%m/%y %H:%M","%m/%d/%y %H:%M","%d/%m/%Y %H:%M","%m/%d/%Y %H:%M",
                "%Y-%m-%d %H:%M","%d/%m/%y %I:%M %p","%m/%d/%y %I:%M %p",
                "%d/%m/%Y %I:%M %p","%m/%d/%Y %I:%M %p"):
        try: return dt.datetime.strptime(f"{d1} {d2}", fmt).isoformat()
        except ValueError: continue
    return None

def _scan_text(text, sensitivity="high"):
    allowed = SENSITIVITY.get(sensitivity)
    hits = []
    for locale, rx, label in THREAT_PATTERNS:
        if allowed is not None and label not in allowed: continue
        for m in rx.finditer(text):
            hits.append({"locale": locale, "label": label, "match": m.group(0)[:120]})
    return hits

def analyze_whatsapp(args):
    p = Path(args.path).expanduser()
    if not p.is_file(): raise SystemExit(f"File not found: {p}")
    sens = getattr(args, "sensitivity", "high") or "high"
    raw = p.read_text(encoding="utf-8", errors="replace")
    messages, current = [], None
    for line in raw.splitlines():
        line = line.replace("\u202f", " ").replace("\u00a0", " ").lstrip("\u200e\u200f\ufeff")
        m = WHATSAPP_LINE.match(line) or WHATSAPP_LINE_ALT.match(line)
        if m:
            d1, d2, sender, text = m.groups()
            current = {"timestamp": _parse_whatsapp_date(d1, d2), "sender": sender.strip(),
                       "text": text.strip(), "hits": _scan_text(text, sens)}
            messages.append(current)
        elif current is not None:
            current["text"] += "\n" + line.strip()
            current["hits"] = _scan_text(current["text"], sens)
    senders = collections.Counter(m["sender"] for m in messages)
    hit_summary = collections.Counter(h["label"] for m in messages for h in m["hits"])
    locale_summary = collections.Counter(h["locale"] for m in messages for h in m["hits"])
    results = {"file": str(p.resolve()), "sha256": sha256_file(p), "messages": len(messages),
               "sensitivity": sens, "senders": dict(senders.most_common()),
               "red_flags": dict(hit_summary), "locales_detected": dict(locale_summary),
               "flagged_messages": [m for m in messages if m["hits"]],
               "first_timestamp": next((m["timestamp"] for m in messages if m["timestamp"]), None),
               "last_timestamp": next((m["timestamp"] for m in reversed(messages) if m["timestamp"]), None),
               "checked_utc": now_iso()}
    print(json.dumps(results, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case); write_json(cp / "whatsapp_analysis.json", results)
        add_case_event(args.case, "whatsapp_analysis",
                       {"file": str(p), "messages": len(messages), "senders": dict(senders.most_common()),
                        "red_flags": dict(hit_summary), "locales": dict(locale_summary), "sensitivity": sens})

def _fix_mojibake(s):
    if not isinstance(s, str): return s
    try: return s.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError): return s

def analyze_insta(args):
    p = Path(args.path).expanduser()
    if not p.is_file(): raise SystemExit(f"File not found: {p}")
    sens = getattr(args, "sensitivity", "high") or "high"
    try: data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as e: raise SystemExit(f"Not valid JSON: {e}")
    messages, participants = [], set()
    raw_msgs = data.get("messages") if isinstance(data, dict) else (data if isinstance(data, list) else [])
    for m in (raw_msgs or []):
        sender = _fix_mojibake(m.get("sender_name") or m.get("sender") or "unknown")
        participants.add(sender)
        text = _fix_mojibake(m.get("content") or m.get("text") or "")
        ts = m.get("timestamp_ms") or m.get("timestamp")
        iso = None
        if isinstance(ts, (int, float)):
            try: iso = dt.datetime.fromtimestamp(ts/1000, dt.timezone.utc).isoformat()
            except (OSError, ValueError): iso = None
        elif isinstance(ts, str): iso = ts
        messages.append({"timestamp": iso, "sender": sender, "text": text, "hits": _scan_text(text, sens)})
    hit_summary = collections.Counter(h["label"] for m in messages for h in m["hits"])
    locale_summary = collections.Counter(h["locale"] for m in messages for h in m["hits"])
    results = {"file": str(p.resolve()), "sha256": sha256_file(p), "messages": len(messages),
               "sensitivity": sens, "participants": sorted(participants), "red_flags": dict(hit_summary),
               "locales_detected": dict(locale_summary),
               "flagged_messages": [m for m in messages if m["hits"]], "checked_utc": now_iso()}
    print(json.dumps(results, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case); write_json(cp / "instagram_analysis.json", results)
        add_case_event(args.case, "instagram_analysis",
                       {"file": str(p), "messages": len(messages), "participants": sorted(participants),
                        "red_flags": dict(hit_summary), "locales": dict(locale_summary), "sensitivity": sens})

def analyze_telegram(args):
    p = Path(args.path).expanduser()
    if not p.is_file(): raise SystemExit(f"File not found: {p}")
    sens = getattr(args, "sensitivity", "high") or "high"
    try: data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as e: raise SystemExit(f"Not valid JSON: {e}")
    raw_msgs = data.get("messages") if isinstance(data, dict) else data
    messages, senders = [], collections.Counter()
    for m in (raw_msgs or []):
        if not isinstance(m, dict): continue
        sender = m.get("from") or m.get("from_id") or "unknown"
        text = m.get("text") or ""
        if isinstance(text, list):
            parts = []
            for t in text:
                if isinstance(t, str): parts.append(t)
                elif isinstance(t, dict) and "text" in t: parts.append(str(t["text"]))
            text = "".join(parts)
        senders[sender] += 1
        messages.append({"timestamp": m.get("date"), "sender": str(sender), "text": text, "hits": _scan_text(text, sens)})
    hit_summary = collections.Counter(h["label"] for m in messages for h in m["hits"])
    locale_summary = collections.Counter(h["locale"] for m in messages for h in m["hits"])
    results = {"file": str(p.resolve()), "sha256": sha256_file(p), "messages": len(messages),
               "sensitivity": sens, "senders": dict(senders.most_common()),
               "red_flags": dict(hit_summary), "locales_detected": dict(locale_summary),
               "flagged_messages": [m for m in messages if m["hits"]], "checked_utc": now_iso()}
    print(json.dumps(results, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case); write_json(cp / "telegram_analysis.json", results)
        add_case_event(args.case, "telegram_analysis",
                       {"file": str(p), "messages": len(messages), "senders": dict(senders.most_common()),
                        "red_flags": dict(hit_summary), "locales": dict(locale_summary), "sensitivity": sens})

FRAUD_TEMPLATES = {
    "bd": {"name": "Bangladesh",
        "channels": [("Cyber Police Centre (CID)","https://www.cid.gov.bd/","cyber@police.gov.bd"),
                     ("National Emergency Service","999","dial 999"),
                     ("Bangladesh Bank (financial fraud)","https://www.bb.org.bd/","fraud@bb.org.bd"),
                     ("BTRC (telecom abuse)","https://www.btrc.gov.bd/","info@btrc.gov.bd")],
        "local_law": "Digital Security Act 2018 / Cyber Security Act 2023, Penal Code ss. 383/384, 406",
        "evidence_tips": "Include a Bengali translation of any foreign-language messages."},
    "us": {"name": "United States",
        "channels": [("FBI IC3","https://www.ic3.gov/","online form"),
                     ("FTC Complaint","https://reportfraud.ftc.gov/","online form"),
                     ("Local police","https://www.usa.gov/local-governments","dial 311"),
                     ("IdentityTheft.gov","https://www.identitytheft.gov/","online form")],
        "local_law": "18 U.S.C. § 1030 (CFAA), § 875, § 2261A, state revenge-porn laws",
        "evidence_tips": "Preserve original emails with full headers."},
    "uk": {"name": "United Kingdom",
        "channels": [("Action Fraud","https://www.actionfraud.police.uk/","0300 123 2040"),
                     ("CEOP (child-related)","https://www.ceop.police.uk/","online form"),
                     ("Report Harmful Content","https://reportharmfulcontent.com/","online form"),
                     ("Local police","101","dial 101")],
        "local_law": "Computer Misuse Act 1990, Malicious Communications Act 1988, Protection from Harassment Act 1997, Online Safety Act 2023",
        "evidence_tips": "UK police prefer the Action Fraud reference number."},
    "eu": {"name": "European Union",
        "channels": [("Europol (via national unit)","https://www.europol.europa.eu/","national cybercrime unit"),
                     ("National cybercrime unit","https://www.europol.europa.eu/partners-agreements","see national portal"),
                     ("National DPA (data misuse)","https://edpb.europa.eu/about-edpb/about-edpb/members_en","national DPA")],
        "local_law": "Directive 2013/40/EU, national stalking/harassment laws, GDPR",
        "evidence_tips": "EU cross-border cases benefit from the national unit's case number."},
    "in": {"name": "India",
        "channels": [("National Cyber Crime Reporting Portal","https://cybercrime.gov.in/","1930"),
                     ("Local cyber cell","https://cybercrime.gov.in/Webform/Helpline.aspx","dial 1930"),
                     ("RBI Ombudsman (financial)","https://rbi.org.in/","online complaint")],
        "local_law": "IT Act 2000 ss. 66C/66D/67, IPC ss. 383/384/503/509",
        "evidence_tips": "Hindi or English translation may be requested."},
    "au": {"name": "Australia",
        "channels": [("ReportCyber (ACSC)","https://www.cyber.gov.au/report-and-recover/report","online form"),
                     ("Scamwatch","https://www.scamwatch.gov.au/","online form"),
                     ("eSafety Commissioner","https://www.esafety.gov.au/","online form")],
        "local_law": "Criminal Code Act 1995, Online Safety Act 2021",
        "evidence_tips": "Report to ReportCyber before contacting the scammer."},
}

def victim_support(args):
    cc = getattr(args, "country", "us") or "us"
    template = FRAUD_TEMPLATES.get(cc)
    if not template: raise SystemExit(f"Country '{cc}' not in registry. Use: {', '.join(sorted(FRAUD_TEMPLATES))}")
    report = {"country": template["name"], "reporting_channels": [],
              "legal_framework": template["local_law"], "evidence_tips": template["evidence_tips"],
              "self_care": ["You are not at fault. Scammers are professionals.",
                            "Do not send more money to 'unlock' funds. That is a recovery scam.",
                            "Stop engaging. Screenshot everything, then block.",
                            "Tell someone you trust. Isolation is the scammer's tool.",
                            "Change passwords to banking, email, and social media.",
                            "Enable 2FA where available, especially on banking.",
                            "If intimate images were leaked, contact platform trust & safety and the police."],
              "recovery_scam_warning": "Any 'recovery agent' asking for an upfront fee is a second scam.",
              "checked_utc": now_iso()}
    for name, url, contact in template["channels"]:
        report["reporting_channels"].append({"name": name, "url": url, "contact": contact})
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case: add_case_event(args.case, "victim_support", report)


def re_domain_takeover(args):
    section("RE-1 — DOMAIN TAKEOVER FINGERPRINT")
    domain = args.target.strip()
    if not domain: raise SystemExit("Provide a domain.")
    if _is_private_host(domain): raise SystemExit(f"Refusing private/loopback: {domain}")
    report = {"target": domain, "checked_utc": now_iso(), "a_records": [], "cname_chain": [],
              "dangling_candidates": [], "service_banners": [], "verdict": "UNKNOWN", "reasons": []}
    try:
        report["a_records"] = sorted({x[4][0] for x in socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)})
    except socket.gaierror as e:
        report["reasons"].append(f"DNS resolution failed: {e}")
    if which("dig"):
        rc, out, _ = run(["dig", "+short", "CNAME", domain], timeout=8)
        if rc == 0:
            for line in out.decode("utf-8","replace").splitlines():
                line = line.strip().rstrip(".")
                if line: report["cname_chain"].append(line)
    if not report["cname_chain"]:
        try:
            canon, aliases, _ = socket.gethostbyname_ex(domain)
            for a in aliases + ([canon] if canon.lower() != domain.lower() else []):
                if a and a not in report["cname_chain"]: report["cname_chain"].append(a)
        except Exception:
            pass
    sigs = {
        "amazonaws.com":"AWS S3/CloudFront","cloudfront.net":"CloudFront","herokudns.com":"Heroku",
        "herokuapp.com":"Heroku","github.io":"GitHub Pages","azurewebsites.net":"Azure",
        "cloudapp.azure.com":"Azure VM","trafficmanager.net":"Azure TM",
        "blob.core.windows.net":"Azure Blob","netlify.app":"Netlify","vercel.app":"Vercel",
        "surge.sh":"Surge","pantheonsite.io":"Pantheon","fastly.net":"Fastly",
        "readthedocs.io":"ReadTheDocs","bitbucket.io":"Bitbucket","s3.amazonaws.com":"S3",
        "storage.googleapis.com":"GCS","wpengine.com":"WPEngine","myshopify.com":"Shopify",
        "zendesk.com":"Zendesk","statuspage.io":"Statuspage","desk.com":"Desk",
        "freshdesk.com":"Freshdesk","unbounce.com":"Unbounce","tumblr.com":"Tumblr",
        "wordpress.com":"WordPress","ghost.io":"Ghost","substack.com":"Substack",
    }
    for c in report["cname_chain"]:
        for sig, desc in sigs.items():
            if c.endswith(sig):
                report["dangling_candidates"].append({"cname": c, "service": sig, "note": desc})
    for scheme in ("https","http"):
        try:
            req = urllib.request.Request(f"{scheme}://{domain}/", headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=8) as r:
                body = r.read(8000).decode("utf-8","replace").lower()
                report["service_banners"].append({"scheme": scheme, "status": r.status,
                                                  "server": r.headers.get("Server",""),
                                                  "body_head": body[:300]})
                for marker in ("no such app","no such bucket","there isn't a github pages site here",
                               "project not found","site not found",
                               "repository not found","this domain is not configured",
                               "no longer available","the specified bucket does not exist"):
                    if marker in body:
                        report["reasons"].append(f"response contains '{marker}' on {scheme}")
                        report["verdict"] = "LIKELY_TAKEOVER"
        except urllib.error.HTTPError as e:
            if e.code == 404: report["service_banners"].append({"scheme": scheme, "status": 404})
        except Exception: pass
    if report["dangling_candidates"] and report["verdict"] == "UNKNOWN":
        report["verdict"] = "REVIEW"
        report["reasons"].append(f"{len(report['dangling_candidates'])} dangling-service CNAME match(es)")
    if report["verdict"] == "UNKNOWN" and not report["dangling_candidates"]:
        report["verdict"] = "NO_OBVIOUS_TAKEOVER"
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case)
        write_json(cp / f"re_domain_takeover_{safe_case_name(domain)}.json", report)
        add_case_event(args.case, "re_domain_takeover",
                       {"target": domain, "verdict": report["verdict"],
                        "dangling": len(report["dangling_candidates"])})

def re_jwt_analyzer(args):
    section("RE-2 — JWT / TOKEN FORENSICS")
    token = args.token.strip()
    if not token: raise SystemExit("Provide a JWT.")
    parts = token.split(".")
    report = {"input_length": len(token), "segments": len(parts), "checked_utc": now_iso(),
              "header": None, "payload": None, "signature_bytes": 0, "claims_analysis": {},
              "warnings": [], "security_findings": []}
    if len(parts) != 3: report["warnings"].append("Not a standard 3-segment JWT")
    def b64d(s):
        s += "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s.encode())
    try: report["header"] = json.loads(b64d(parts[0]))
    except Exception as e: report["warnings"].append(f"header decode failed: {e}")
    try: report["payload"] = json.loads(b64d(parts[1]))
    except Exception as e: report["warnings"].append(f"payload decode failed: {e}")
    if len(parts) > 2:
        try: report["signature_bytes"] = len(b64d(parts[2]))
        except Exception: report["signature_bytes"] = len(parts[2])
    h = report["header"] or {}
    alg = (h.get("alg") or "").upper()
    if alg == "NONE": report["security_findings"].append("CRITICAL: alg=none")
    elif alg in ("HS256","HS384","HS512"): report["security_findings"].append(f"{alg} — shared-secret signing")
    elif alg.startswith(("RS","ES")): report["security_findings"].append(f"{alg} — asymmetric signing")
    if "jku" in h and h["jku"]: report["security_findings"].append("jku header present")
    if "jwk" in h: report["security_findings"].append("jwk embedded")
    if "kid" in h and (h["kid"] == "" or ".." in str(h["kid"]) or "/" in str(h["kid"])):
        report["security_findings"].append("kid looks suspicious")
    p = report["payload"] or {}
    if isinstance(p, dict):
        exp, iat, now_ts = p.get("exp"), p.get("iat"), int(time.time())
        if isinstance(exp, (int,float)):
            if exp < now_ts: report["security_findings"].append(f"token EXPIRED {int((now_ts-exp)/86400)}d ago")
            else: report["security_findings"].append(f"token valid for {int((exp-now_ts)/3600)}h")
        if isinstance(iat, (int,float)) and iat > now_ts + 3600: report["security_findings"].append("iat in the future")
        if p.get("admin") is True or str(p.get("role","")).lower() in ("admin","root","superuser"):
            report["security_findings"].append("token carries privileged role/admin")
        for k in ("email","phone","sub","username","iss"):
            if k in p: report["claims_analysis"][k] = str(p[k])[:120]
        if "aud" in p:
            aud = p["aud"]; report["claims_analysis"]["aud"] = aud if isinstance(aud,str) else ",".join(map(str,aud))
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case)
        write_json(cp / f"re_jwt_{int(time.time())}.json", report)
        add_case_event(args.case, "re_jwt", {"findings": report["security_findings"]})

def re_apk_static(args):
    section("RE-3 — APK / ZIP STATIC ANALYSIS")
    p = Path(args.path).expanduser()
    if not p.is_file(): raise SystemExit(f"File not found: {p}")
    report = {"file": str(p.resolve()), "size_bytes": p.stat().st_size, "sha256": sha256_file(p),
              "checked_utc": now_iso(), "is_apk": p.suffix.lower() == ".apk",
              "manifest_summary": {}, "dex_count": 0, "native_libs": [], "assets": [],
              "suspicious_strings": [], "dangerous_perms": [], "urls_found": [],
              "domains_found": [], "email_addresses": [], "verdict": "INFO"}
    dangerous = {"android.permission.SEND_SMS","android.permission.RECEIVE_SMS",
                 "android.permission.READ_SMS","android.permission.READ_CONTACTS",
                 "android.permission.READ_CALL_LOG","android.permission.CALL_PHONE",
                 "android.permission.RECORD_AUDIO","android.permission.CAMERA",
                 "android.permission.ACCESS_FINE_LOCATION","android.permission.READ_PHONE_STATE",
                 "android.permission.WRITE_EXTERNAL_STORAGE","android.permission.REQUEST_INSTALL_PACKAGES",
                 "android.permission.SYSTEM_ALERT_WINDOW","android.permission.BIND_ACCESSIBILITY_SERVICE",
                 "android.permission.BIND_DEVICE_ADMIN"}
    try:
        with zipfile.ZipFile(p) as z:
            names = z.namelist()
            report["dex_count"] = sum(1 for n in names if n.endswith(".dex"))
            report["native_libs"] = [n for n in names if n.endswith(".so")]
            manifest_bytes = b""
            for n in names:
                if n == "AndroidManifest.xml": manifest_bytes = z.read(n); break
            if manifest_bytes:
                try:
                    root = ET.fromstring(manifest_bytes)
                    perms = []
                    report["manifest_summary"]["package"] = root.get("package")
                    for el in root.iter():
                        if el.tag.split("}")[-1] in ("uses-permission","uses-permission-sdk-23"):
                            for k, v in el.attrib.items():
                                if k.endswith("name"): perms.append(v)
                    report["manifest_summary"]["permissions"] = sorted(set(perms))
                    report["dangerous_perms"] = [perm for perm in perms if perm in dangerous]
                except ET.ParseError:
                    report["manifest_summary"]["note"] = "manifest is binary-encoded (AAPT)"
            strings_found, urls, domains, emails = [], set(), set(), set()
            url_re = re.compile(rb"https?://[A-Za-z0-9.\-_/:%?=#&+~]+")
            dom_re = re.compile(rb"\b([a-z0-9][a-z0-9-]{1,60}\.[a-z]{2,10})\b")
            em_re  = re.compile(rb"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
            for n in names:
                if not n.endswith((".dex",".so",".xml")): continue
                try: data = z.read(n)
                except Exception: continue
                for u in url_re.findall(data)[:500]: urls.add(u.decode("latin-1","replace")[:300])
                for d in dom_re.findall(data)[:500]:
                    dd = d.decode("latin-1","replace").lower()
                    if not dd.endswith((".png",".jpg",".jpeg",".gif",".xml",".dex",".so",".apk",".class")):
                        domains.add(dd)
                for e in em_re.findall(data)[:200]: emails.add(e.decode("latin-1","replace"))
                for sig in SUSPICIOUS_STRINGS:
                    if sig in data.lower():
                        strings_found.append({"file": n, "string": sig.decode("latin-1","replace")})
            report["urls_found"], report["domains_found"] = sorted(urls)[:200], sorted(domains)[:200]
            report["email_addresses"] = sorted(emails)[:100]
            report["suspicious_strings"] = strings_found[:50]
            report["assets"] = [n for n in names if n.startswith("assets/")][:100]
    except zipfile.BadZipFile as e:
        report["error"] = f"not a valid zip/apk: {e}"
    if report["dangerous_perms"]: report["verdict"] = "HIGH_RISK_PERMISSIONS"
    if report["suspicious_strings"]: report["verdict"] = "SUSPICIOUS_STRINGS_FOUND"
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case)
        write_json(cp / f"re_apk_{p.stem}.json", report)
        add_case_event(args.case, "re_apk_static",
                       {"file": str(p), "verdict": report["verdict"],
                        "dangerous_perms": len(report["dangerous_perms"])})

def re_office_macro(args):
    section("RE-4 — OFFICE / OOXML MACRO HUNT")
    p = Path(args.path).expanduser()
    if not p.is_file(): raise SystemExit(f"File not found: {p}")
    report = {"file": str(p.resolve()), "sha256": sha256_file(p), "checked_utc": now_iso(),
              "has_macros": False, "macro_files": [], "embedded_objects": [], "external_refs": [],
              "autoexec_indicators": [], "shell_indicators": [], "suspicious_strings": [],
              "verdict": "CLEAN"}
    try:
        with zipfile.ZipFile(p) as z:
            names = z.namelist()
            for n in names:
                if "vbaProject.bin" in n or n.endswith(".vba"):
                    report["macro_files"].append(n); report["has_macros"] = True
                if n.startswith(("word/embeddings/","xl/embeddings/","ppt/embeddings/")):
                    report["embedded_objects"].append(n)
            ext_re = re.compile(rb"https?://[A-Za-z0-9.\-_/:%?=#&+~]{6,200}")
            for n in names:
                if not n.endswith((".rels",".xml")): continue
                try: data = z.read(n)
                except Exception: continue
                for u in ext_re.findall(data)[:50]:
                    s = u.decode("latin-1","replace")
                    if "schemas.openxmlformats.org" in s or "schemas.microsoft.com" in s: continue
                    report["external_refs"].append({"part": n, "url": s[:300]})
            for n in report["macro_files"]:
                try: data = z.read(n)
                except Exception: continue
                lower = data.lower()
                for sig in (b"autoopen",b"document_open",b"workbook_open",b"autoclose",
                            b"document_close",b"workbook_close",b"autoexec"):
                    if sig in lower: report["autoexec_indicators"].append(sig.decode())
                for sig in (b"wscript.shell",b"shell(",b"powershell",b"cmd.exe",
                            b"createobject",b"urldownloadtofile",b"adodb.stream",
                            b"mshta",b"rundll32",b"regsvr32"):
                    if sig in lower: report["shell_indicators"].append(sig.decode("latin-1","replace"))
                for sig in SUSPICIOUS_STRINGS:
                    if sig in lower: report["suspicious_strings"].append(sig.decode("latin-1","replace"))
    except zipfile.BadZipFile as e:
        report["error"] = f"not OOXML: {e}"
    if report["shell_indicators"] or report["suspicious_strings"]: report["verdict"] = "SUSPICIOUS"
    if report["macro_files"] and report["autoexec_indicators"]: report["verdict"] = "MACRO_AUTOEXEC"
    if report["embedded_objects"] and report["verdict"] == "CLEAN": report["verdict"] = "REVIEW_EMBEDS"
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case)
        write_json(cp / f"re_office_{p.stem}.json", report)
        add_case_event(args.case, "re_office_macro",
                       {"file": str(p), "verdict": report["verdict"], "has_macros": report["has_macros"]})

def re_ssl_pivot(args):
    section("RE-5 — TLS CERTIFICATE PIVOT")
    target = args.target.strip()
    if not target: raise SystemExit("Provide a hostname or IP.")
    if _is_private_host(target): raise SystemExit(f"Refusing private/loopback: {target}")
    report = {"target": target, "checked_utc": now_iso(), "tls": {}, "san_domains": [],
              "san_ips": [], "pivots": [], "subdomains_from_cert": [], "warnings": []}
    tls = _tls_cert_info(target)
    report["tls"] = tls
    for san in tls.get("san", []) or []:
        san = san.strip()
        if not san: continue
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", san): report["san_ips"].append(san)
        elif re.fullmatch(r"[A-Za-z0-9.\-]+", san): report["san_domains"].append(san)
    parts = target.split(".")
    base_root = ".".join(parts[-2:]) if len(parts) >= 2 else target
    for d in report["san_domains"]:
        report["pivots"].append(d)
        if d.endswith("." + base_root) and d != target:
            report["subdomains_from_cert"].append(d)
    for ip in report["san_ips"]:
        if _is_private_host(ip):
            report["warnings"].append(f"SAN IP {ip} is private-network — possible internal leak")
    if tls.get("error"): report["warnings"].append(f"TLS error: {tls['error']}")
    if not report["san_domains"] and not report["san_ips"]:
        report["warnings"].append("certificate exposes no SANs — pivot limited")
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case)
        write_json(cp / f"re_ssl_{safe_case_name(target)}.json", report)
        add_case_event(args.case, "re_ssl_pivot",
                       {"target": target, "san_domains": len(report["san_domains"]),
                        "subdomains": len(report["subdomains_from_cert"])})

def re_js_deobfuscate(args):
    section("RE-6 — JAVASCRIPT / SCRIPT DE-OBFUSCATION")
    if args.path:
        p = Path(args.path).expanduser()
        if not p.is_file(): raise SystemExit(f"File not found: {p}")
        src = p.read_text(encoding="utf-8", errors="replace")
    elif args.url:
        fetched = _fetch_page(args.url, BROWSER_UA)
        if fetched.get("error"): raise SystemExit(f"Fetch failed: {fetched['error']}")
        src = fetched.get("_body") or ""
    else: raise SystemExit("Provide --path or --url")
    report = {"source": args.path or args.url, "checked_utc": now_iso(), "input_size": len(src),
              "urls": [], "domains": [], "ips": [], "evasion_hints": [], "suspicious_strings": [],
              "decoded_chunks": [], "verdict": "INFO"}
    url_re = re.compile(r"https?://[A-Za-z0-9.\-_/:%?=#&+~]{6,300}")
    dom_re = re.compile(r"\b([a-z0-9][a-z0-9-]{1,60}\.[a-z]{2,10})\b")
    ip_re  = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    hex_re = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
    esc_re = re.compile(r"(?:\\u[0-9a-fA-F]{4}){3,}")
    b64_re = re.compile(r"(?:[A-Za-z0-9+/]{40,}={0,2})")
    report["urls"] = sorted(set(url_re.findall(src)))[:200]
    report["domains"] = sorted({d for d in dom_re.findall(src)
                                if "." in d and not d.endswith((".png",".jpg",".jpeg",".gif",".css",".js",".svg",".ico",".woff",".woff2",".ttf"))})[:200]
    report["ips"] = sorted(set(ip_re.findall(src)))[:100]
    for sig in SUSPICIOUS_STRINGS:
        if sig in src.encode("latin-1","replace").lower():
            report["suspicious_strings"].append(sig.decode("latin-1","replace"))
    for sig in (b"eval(",b"atob(",b"unescape(",b"fromCharCode",b"document.write",b"innerHTML",b"new Function("):
        if sig in src.encode("latin-1","replace"): report["evasion_hints"].append(sig.decode("latin-1","replace"))
    for m in list(hex_re.finditer(src))[:20]:
        try: dec = bytes.fromhex(m.group(0).replace("\\x","")).decode("utf-8","replace")
        except Exception: continue
        if any(c.isprintable() for c in dec): report["decoded_chunks"].append({"kind":"hex","preview":dec[:400]})
    for m in list(esc_re.finditer(src))[:20]:
        try: dec = m.group(0).encode().decode("unicode_escape")
        except Exception: continue
        if any(c.isprintable() for c in dec): report["decoded_chunks"].append({"kind":"unicode","preview":dec[:400]})
    for m in list(b64_re.finditer(src))[:10]:
        s = m.group(0)
        try:
            dec = base64.b64decode(s + "=" * (-len(s) % 4), validate=False).decode("utf-8","replace")
            if sum(c.isprintable() for c in dec) / max(1,len(dec)) > 0.7:
                report["decoded_chunks"].append({"kind":"base64","preview":dec[:400]})
        except Exception: continue
    for chunk in report["decoded_chunks"]:
        for u in url_re.findall(chunk["preview"]): report["urls"].append(u)
    report["urls"] = sorted(set(report["urls"]))[:300]
    if report["suspicious_strings"]: report["verdict"] = "SUSPICIOUS"
    if report["evasion_hints"] and report["verdict"] == "INFO": report["verdict"] = "EVASION_HINTS"
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case)
        write_json(cp / f"re_js_{int(time.time())}.json", report)
        add_case_event(args.case, "re_js_deobfuscate",
                       {"source": report["source"], "urls": len(report["urls"]),
                        "decoded": len(report["decoded_chunks"]), "verdict": report["verdict"]})

_DISPOSABLE = {
    "mailinator.com","guerrillamail.com","10minutemail.com","tempmail.com","yopmail.com",
    "throwawaymail.com","getnada.com","sharklasers.com","trashmail.com","dispostable.com",
    "temp-mail.org","fakeinbox.com","maildrop.cc","mintemail.com","mailnesia.com",
    "spamgourmet.com","tempail.com","emailondeck.com","mohmal.com","burnermail.io",
    "33mail.com","anonbox.net","harakirimail.com","tempr.email","tempinbox.com",
    "wegwerfemail.de","trbvm.com","mvrht.com","spambog.com",
}

def _is_disposable_domain(domain):
    return domain.lower().strip(".") in _DISPOSABLE

def _email_provider(domain):
    providers = {"gmail.com":"Google","googlemail.com":"Google","outlook.com":"Microsoft",
                 "hotmail.com":"Microsoft","live.com":"Microsoft","yahoo.com":"Yahoo!",
                 "ymail.com":"Yahoo!","protonmail.com":"ProtonMail","proton.me":"ProtonMail",
                 "tutanota.com":"Tutanota","tuta.io":"Tuta","icloud.com":"Apple",
                 "me.com":"Apple","mac.com":"Apple","yandex.com":"Yandex","yandex.ru":"Yandex",
                 "zoho.com":"Zoho","gmx.com":"GMX","gmx.net":"GMX","aol.com":"AOL",
                 "mail.com":"Mail.com","fastmail.com":"Fastmail","hey.com":"HEY",
                 "qq.com":"Tencent","163.com":"NetEase","126.com":"NetEase","sina.com":"Sina"}
    return providers.get(domain.lower(), "custom")

def _probe_profile(name, tmpl, username):
    url = tmpl.format(u=urllib.parse.quote(username))
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=8) as r:
            body = r.read(4000).lower()
            missing = (b"page not found", b"user not found", b"doesn't exist", b"does not exist", b"isn't available")
            return {"platform": name, "url": url, "status": r.status,
                    "likely_exists": r.status == 200 and not any(m in body for m in missing)}
    except urllib.error.HTTPError as e:
        return {"platform": name, "url": url, "status": e.code, "likely_exists": False}
    except Exception as e:
        return {"platform": name, "url": url, "error": str(e)}

def re_social_pivot(args):
    section("RE-7 — SOCIAL / IDENTIFIER PIVOT (SELF-POWERED)")
    ident = args.identifier.strip()
    if not ident: raise SystemExit("Provide a username, email, or handle.")
    kind = "unknown"
    if re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", ident): kind = "email"
    elif ident.startswith("@"): kind = "handle"; ident = ident[1:]
    elif re.fullmatch(r"[A-Za-z0-9_.\-]{2,64}", ident): kind = "username"
    report = {"input": args.identifier, "kind": kind, "normalized": ident,
              "checked_utc": now_iso(), "platform_hits": [], "email_analysis": {},
              "domain_analysis": {}, "notes": []}
    username = ident
    if kind == "email":
        local, domain = username.split("@", 1)
        report["email_analysis"] = {"local_part": local, "domain": domain,
                                    "provider": _email_provider(domain),
                                    "is_disposable": _is_disposable_domain(domain),
                                    "role_account": local.lower() in ("admin","root","info","support","sales","contact","help")}
        mx = []
        if which("dig"):
            rc, out, _ = run(["dig", "+short", "MX", domain], timeout=8)
            if rc == 0:
                for line in out.decode("utf-8", "replace").splitlines():
                    line = line.strip().rstrip(".")
                    if line: mx.append(line)
        report["email_analysis"]["mx"] = mx
        username = local
    platforms = [
        ("GitHub","https://github.com/{u}"),("GitLab","https://gitlab.com/{u}"),
        ("Bitbucket","https://bitbucket.org/{u}"),("Reddit","https://www.reddit.com/user/{u}"),
        ("Twitter/X","https://twitter.com/{u}"),("Instagram","https://www.instagram.com/{u}/"),
        ("TikTok","https://www.tiktok.com/@{u}"),("Telegram","https://t.me/{u}"),
        ("Pinterest","https://www.pinterest.com/{u}/"),("Medium","https://medium.com/@{u}"),
        ("Dev.to","https://dev.to/{u}"),("Keybase","https://keybase.io/{u}"),
        ("HackerNews","https://news.ycombinator.com/user?id={u}"),("Twitch","https://www.twitch.tv/{u}"),
        ("YouTube","https://www.youtube.com/@{u}"),("SoundCloud","https://soundcloud.com/{u}"),
        ("Spotify","https://open.spotify.com/user/{u}"),("Steam","https://steamcommunity.com/id/{u}"),
        ("Docker Hub","https://hub.docker.com/u/{u}"),("PyPI","https://pypi.org/user/{u}/"),
        ("NPM","https://www.npmjs.com/~{u}"),("CodePen","https://codepen.io/{u}"),
        ("Flickr","https://www.flickr.com/people/{u}/"),("Vimeo","https://vimeo.com/{u}"),
        ("AboutMe","https://about.me/{u}"),
    ]
    if username:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            report["platform_hits"] = list(ex.map(lambda pt: _probe_profile(pt[0], pt[1], username), platforms))
    print(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    if args.case:
        cp = case_path(args.case)
        write_json(cp / f"re_social_{safe_case_name(ident)}.json", report)
        add_case_event(args.case, "re_social_pivot",
                       {"input": args.identifier, "kind": kind,
                        "hits": sum(1 for h in report["platform_hits"] if h.get("likely_exists"))})


TOOL_REGISTRY = {
    "1": {"name":"BLACKBIRD","repo":"https://github.com/p1ngul1n0/blackbird",
          "clone_name":"blackbird","category":"username",
          "entry_candidates":["blackbird.py","main.py"],
          "run":"auto","prefer_flags":["--verbose"],"pip":None},
    "2": {"name":"MAIGRET","repo":None,"clone_name":"maigret","category":"username",
          "entry_candidates":[],"run":"maigret {target} -a -v --html -J simple --folderoutput {outdir}","pip":"maigret"},
    "3": {"name":"GOBLIN-Tsunami","repo":"https://github.com/sylhetyhackvenger/GOBLIN-Tsunami",
          "clone_name":"goblin_tsunami","category":"dorking",
          "entry_candidates":["goblin_tsunami.py","main.py"],
          "run":"auto","pip":None},
    "4": {"name":"APEXORA","repo":"https://github.com/sylhetyhackvenger/APEXORA",
          "clone_name":"apexora","category":"firewall",
          "entry_candidates":["apexora.py","main.py"],
          "run":"auto","pip":None},
    "5": {"name":"SubOracle","repo":"https://github.com/sylhetyhackvenger/SubOracle",
          "clone_name":"suboracle","category":"subdomain",
          "entry_candidates":["suboracle.py","main.py"],
          "run":"auto","pip":None},
    "6": {"name":"DIGITALDART","repo":"https://github.com/sylhetyhackvenger/DIGITALDART",
          "clone_name":"digitaldart","category":"email",
          "entry_candidates":["digitaldart.py","main.py"],
          "run":"auto","pip":None},
    "7": {"name":"ONYXINT","repo":"https://github.com/sylhetyhackvenger/ONYXINT",
          "clone_name":"onyxint","category":"darkweb",
          "entry_candidates":["onyxint.py","main.py"],
          "run":"auto","pip":None},
    "8": {"name":"NombreHUNT","repo":"https://github.com/sylhetyhackvenger/NombreHUNT",
          "clone_name":"nombrehunt","category":"phone",
          "entry_candidates":["main.py","nombrehunt.py"],
          "run":"auto","pip":None},
}

def _tool_clone_dir(key):
    return TOOLS_DIR / TOOL_REGISTRY[key]["clone_name"]

_SKIP_SCRIPTS = {"setup.py", "conf.py", "__init__.py", "install.py", "uninstall.py"}

_SKIP_DIRS = {"venv", ".venv", "env", "node_modules", "tests", "test", "docs", "doc", "examples", "build", "dist", "__pycache__", "site-packages"}
_PREFERRED_NAMES = ("main.py", "run.py", "start.py", "app.py", "cli.py", "__main__.py")

def _find_entry_script(tool_dir, candidates):
    if not tool_dir.exists(): return None
    subdirs = sorted(p for p in tool_dir.iterdir()
                     if p.is_dir() and not p.name.startswith(".") and p.name not in _SKIP_DIRS)[:12]
    roots = [tool_dir] + subdirs
    def listing(root):
        try: return {p.name.lower(): p for p in root.iterdir() if p.is_file()}
        except OSError: return {}
    listings = [(root, listing(root)) for root in roots]
    stem = tool_dir.name.lower()
    wanted = [c.lower() for c in candidates] + [stem + ".py", stem.replace("_", "-") + ".py"] + list(_PREFERRED_NAMES)
    for name in wanted:
        for root, files in listings:
            if name in files and name not in _SKIP_SCRIPTS:
                return files[name].relative_to(tool_dir).as_posix()
    for root, files in listings:
        best, best_size = None, -1
        for n, p in files.items():
            if not n.endswith(".py") or n.startswith(("_", "test")) or n in _SKIP_SCRIPTS: continue
            try: text = p.read_text(encoding="utf-8", errors="replace")
            except OSError: continue
            if "__main__" in text and len(text) > best_size:
                best, best_size = p, len(text)
        if best: return best.relative_to(tool_dir).as_posix()
    for root, files in listings:
        pys = sorted(p for n, p in files.items() if n.endswith(".py") and not n.startswith(("_", "test")) and n not in _SKIP_SCRIPTS)
        if pys: return pys[0].relative_to(tool_dir).as_posix()
    for root in subdirs:
        if (root / "__main__.py").is_file(): return (root / "__main__.py").relative_to(tool_dir).as_posix()
    for root, files in listings:
        for n, p in files.items():
            if n.endswith(".sh"): return p.relative_to(tool_dir).as_posix()
    return None

def _pip_exe_ok(module):
    try:
        r = subprocess.run([sys.executable, "-c", f"import {module}"], capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False

def _pip_console_ok(console_name):
    if which(console_name): return True
    try:
        r = subprocess.run([console_name, "--version"], capture_output=True, timeout=5)
        return r.returncode == 0 or r.returncode == 2
    except Exception:
        return False

def _tool_ready(key):
    entry = TOOL_REGISTRY[key]
    if entry.get("pip"):
        return _pip_exe_ok(entry["pip"]) or _pip_console_ok(entry["name"].lower()) or _pip_console_ok(entry["pip"])
    d = _tool_clone_dir(key)
    return d.exists() and _find_entry_script(d, entry["entry_candidates"]) is not None

def _pip_install(extra, cwd=None, timeout=900):
    base = [sys.executable, "-m", "pip", "install"]
    last = b""
    for flags in ([], ["--user"], ["--break-system-packages"], ["--user", "--break-system-packages"]):
        rc, out, err = run(base + flags + extra, timeout=timeout, cwd=cwd)
        if rc == 0: return True, b""
        last = err or out
    return False, last

def _download_repo_zip(repo_url, dest):
    parts = urllib.parse.urlparse(repo_url).path.strip("/").split("/")
    if len(parts) < 2: return False, "bad repo url"
    owner, name = parts[0], parts[1]
    if name.endswith(".git"): name = name[:-4]
    err = "no branch downloaded"
    for br in ("main", "master"):
        url = f"https://codeload.github.com/{owner}/{name}/zip/refs/heads/{br}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=60) as r:
                data = r.read()
        except Exception as e:
            err = f"{br}: {e}"; continue
        tmp = Path(tempfile.mkdtemp(prefix="tool_"))
        try:
            zp = tmp / "r.zip"
            zp.write_bytes(data)
            with zipfile.ZipFile(zp) as z: z.extractall(tmp / "x")
            roots = list((tmp / "x").iterdir())
            srcdir = roots[0] if len(roots) == 1 and roots[0].is_dir() else tmp / "x"
            if dest.exists(): shutil.rmtree(dest, ignore_errors=True)
            shutil.copytree(srcdir, dest)
            return True, ""
        except Exception as e:
            err = f"{br}: {e}"
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return False, err

def _tool_clone(key, force=False):
    entry = TOOL_REGISTRY[key]
    if entry.get("pip"):
        ok, err = _pip_install(["--upgrade", entry["pip"]])
        if not ok: return {"ok": False, "reason": err.decode("utf-8", "replace")[-800:]}
        return {"ok": True, "note": "pip installed"}
    dest = _tool_clone_dir(key)
    if not force and dest.exists() and _find_entry_script(dest, entry["entry_candidates"]):
        return {"ok": True, "note": "already cloned", "path": str(dest)}
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists(): shutil.rmtree(dest, ignore_errors=True)
    errors = []
    if which("git"):
        rc, out, err = run(["git", "clone", "--depth", "1", entry["repo"], str(dest)], timeout=300)
        if rc != 0:
            errors.append("git: " + err.decode("utf-8", "replace")[-300:])
            shutil.rmtree(dest, ignore_errors=True)
    if not dest.exists():
        ok, e = _download_repo_zip(entry["repo"], dest)
        if not ok:
            errors.append("zip: " + e)
            return {"ok": False, "reason": " | ".join(errors)}
    warnings = []
    req = dest / "requirements.txt"
    if req.is_file():
        ok, err = _pip_install(["-r", str(req)], cwd=str(dest))
        if not ok: warnings.append("requirements install failed: " + err.decode("utf-8", "replace")[-400:])
    script = _find_entry_script(dest, entry["entry_candidates"])
    if not script:
        return {"ok": False, "reason": "downloaded but no Python entry-point found", "path": str(dest)}
    return {"ok": True, "path": str(dest), "script": script, "warnings": warnings}

def _console_path(name):
    exe = shutil.which(name)
    if exe: return exe
    import sysconfig, site
    for d in {sysconfig.get_path("scripts"), os.path.join(site.getuserbase(), "bin")}:
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK): return p
    return None

_PIP_NAMES = {"bs4": "beautifulsoup4", "yaml": "pyyaml", "PIL": "pillow", "cv2": "opencv-python-headless",
              "dns": "dnspython", "Crypto": "pycryptodome", "OpenSSL": "pyopenssl", "socks": "pysocks",
              "dotenv": "python-dotenv", "sklearn": "scikit-learn", "whois": "python-whois",
              "magic": "python-magic", "serial": "pyserial", "nmap": "python-nmap", "git": "gitpython",
              "jwt": "pyjwt", "telegram": "python-telegram-bot", "discord": "discord.py",
              "googlesearch": "googlesearch-python", "fake_useragent": "fake-useragent",
              "psycopg2": "psycopg2-binary", "dateutil": "python-dateutil", "attr": "attrs",
              "docx": "python-docx", "pptx": "python-pptx", "skimage": "scikit-image",
              "user_agents": "user-agents", "requests_html": "requests-html", "Levenshtein": "python-Levenshtein"}

_NO_INSTALL = {"msvcrt", "winreg", "_winreg", "win32api", "win32con", "win32com", "pywintypes", "readline",
               "pwd", "grp", "termios", "fcntl", "resource", "curses", "gi", "dbus", "apt", "apt_pkg",
               "Foundation", "AppKit", "objc", "android", "jnius", "tkinter", "_tkinter"}

def _console_path(name):
    exe = shutil.which(name)
    if exe: return exe
    import sysconfig, site
    for d in {sysconfig.get_path("scripts"), os.path.join(site.getuserbase(), "bin")}:
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK): return p
    return None

def _tool_base(key):
    entry = TOOL_REGISTRY[key]
    if entry.get("pip"):
        exe = _console_path(entry["pip"])
        return ([exe] if exe else [sys.executable, "-m", entry["pip"]]), None, None
    dest = _tool_clone_dir(key)
    script = _find_entry_script(dest, entry["entry_candidates"])
    if not script: return None, None, None
    if script.endswith(".sh"):
        return ["bash", script], str(dest), script
    if script.endswith("/__main__.py"):
        return [sys.executable, "-m", script.split("/")[0]], str(dest), script
    return [sys.executable, script], str(dest), script

def _scan_imports(root):
    names = set()
    count = 0
    for p in root.rglob("*.py"):
        if any(part in _SKIP_DIRS or part.startswith(".") for part in p.relative_to(root).parts[:-1]): continue
        count += 1
        if count > 400: break
        try: tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except Exception: continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names: names.add(a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
    return names

def _local_modules(root):
    local = set()
    for p in root.rglob("*"):
        if p.is_file() and p.suffix == ".py": local.add(p.stem)
        elif p.is_dir(): local.add(p.name)
        if len(local) > 5000: break
    return local

def _missing_modules(root):
    stdlib = getattr(sys, "stdlib_module_names", set())
    local = _local_modules(root)
    missing = []
    for n in sorted(_scan_imports(root)):
        if n in stdlib or n in local or n in _NO_INSTALL: continue
        try:
            if importlib.util.find_spec(n) is None: missing.append(n)
        except (ImportError, ValueError):
            missing.append(n)
    return missing

def _install_modules(mods, say=True):
    failed = []
    for m in mods[:25]:
        pkg = _PIP_NAMES.get(m, m)
        if say: print(_c(f"  installing module '{m}' (pip: {pkg})…", "96"))
        ok, err = _pip_install([pkg], timeout=900)
        if not ok:
            failed.append(m)
            if say: print(_c(f"    failed: {err.decode('utf-8', 'replace').strip()[-200:]}", "93"))
    importlib.invalidate_caches()
    return failed

def _analyze_script(path):
    info = {"argparse": False, "options": [], "subcommands": [], "interactive": False,
            "uses_argv": False, "doc": "", "parse_error": None}
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(text)
    except Exception as e:
        info["parse_error"] = str(e); return info
    info["doc"] = (ast.get_docstring(tree) or "")[:400]
    uses_click = bool(re.search(r"^\s*(import click|from click)", text, re.M))
    uses_typer = bool(re.search(r"^\s*(import typer|from typer)", text, re.M))
    flag_actions = {"store_true", "store_false", "count", "help", "version", "store_const", "append_const"}
    def const(node, default=None):
        return node.value if isinstance(node, ast.Constant) else default
    def add_option(strs, kw, click_style=False):
        positional = not strs[0].startswith("-")
        kwd = {k.arg: k.value for k in kw if k.arg}
        action = const(kwd.get("action"), "store")
        takes = action not in flag_actions
        if click_style and const(kwd.get("is_flag"), False): takes = False
        if positional: required = const(kwd.get("nargs"), None) not in ("?", "*") and const(kwd.get("required"), True)
        else: required = bool(const(kwd.get("required"), False))
        info["options"].append({"flags": strs, "positional": positional, "required": bool(required),
                                "takes_value": takes, "help": str(const(kwd.get("help"), ""))[:120]})
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
            strs = [a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
            if name in ("add_argument", "add_option") and strs:
                add_option(strs, node.keywords); info["argparse"] = True
            elif name == "add_parser" and strs:
                info["subcommands"].append(strs[0])
            elif name in ("option", "argument") and strs and (uses_click or uses_typer):
                add_option(strs, node.keywords, True); info["argparse"] = True
            elif name in ("input", "raw_input"):
                info["interactive"] = True
        elif isinstance(node, ast.Attribute) and node.attr == "argv" and isinstance(node.value, ast.Name) and node.value.id == "sys":
            info["uses_argv"] = True
    if uses_typer and not info["argparse"]: info["argparse"] = True
    return info

_TARGET_FLAGS = {
    "username": ("--username", "-u", "--user", "--name", "--nick", "--target", "-t"),
    "subdomain": ("--domain", "-d", "--target", "-t", "--url", "-u", "--host"),
    "email": ("--email", "-e", "--mail", "--address", "--target", "-t"),
    "phone": ("--phone", "-p", "--number", "--num", "--target", "-t"),
    "darkweb": ("--query", "-q", "--search", "-s", "--keyword", "--target", "-t"),
    "dorking": ("--query", "-q", "--dork", "--target", "-t", "--domain", "-d"),
    "firewall": ("--domain", "-d", "--target", "-t", "--host", "--url"),
}

def _has_flag(info, flag):
    return any(flag in o["flags"] for o in info["options"])

def _plan_args(info, category, target):
    opts = info["options"]
    chosen = None
    if target:
        for f in _TARGET_FLAGS.get(category, ("--target", "-t")):
            for o in opts:
                if o["takes_value"] and not o["positional"] and f in o["flags"]:
                    chosen = o; break
            if chosen: break
        if chosen is None:
            pos = [o for o in opts if o["positional"]]
            if pos: chosen = pos[0]
    args, notes = [], []
    if chosen:
        if chosen["positional"]:
            args = [target]; notes.append(f"target passed as positional argument '{chosen['flags'][0]}'")
        else:
            flag = max(chosen["flags"], key=len)
            args = [flag, target]; notes.append(f"target passed with {flag}")
    elif target and info["uses_argv"] and not info["argparse"]:
        args = [target]; notes.append("target passed as first command-line argument")
    elif target:
        notes.append("this tool takes no target argument; type it when the tool asks, or use the auto-type prompt")
    missing = [o for o in opts if o["required"] and o is not chosen and o["flags"][0] not in ("-h", "--help")]
    needs_input = bool(missing) or bool(info["subcommands"])
    if missing:
        notes.append("required options not filled automatically: " + ", ".join(o["flags"][0] for o in missing))
    if info["subcommands"]:
        notes.append("tool uses sub-commands: " + ", ".join(info["subcommands"][:10]))
    return args, needs_input, notes, bool(chosen) or bool(args)

def _tool_plan(key, target, outdir=None):
    entry = TOOL_REGISTRY[key]
    base, cwd, script = _tool_base(key)
    if not base: return None
    if outdir is None:
        outdir = TOOLS_DIR.parent / "tool_output" / entry["clone_name"]
    Path(outdir).mkdir(parents=True, exist_ok=True)
    plan = {"cwd": cwd, "script": script, "notes": [], "info": None, "needs_input": False, "outdir": str(outdir)}
    if entry["run"] != "auto":
        cmd = list(base)
        for t in shlex.split(entry["run"])[1:]:
            t = t.replace("{script}", "").replace("{target}", target or "").replace("{outdir}", str(outdir))
            if t: cmd.append(t)
        plan.update({"cmd": cmd, "interactive": "{target}" not in entry["run"], "target_used": bool(target)})
        return plan
    info = _analyze_script(Path(cwd) / script) if script and script.endswith(".py") and cwd else {
        "argparse": False, "options": [], "subcommands": [], "interactive": True, "uses_argv": False, "doc": "", "parse_error": None}
    args, needs_input, notes, used = _plan_args(info, entry["category"], target)
    for extra in entry.get("prefer_flags", []):
        if _has_flag(info, extra): args.append(extra)
    plan.update({"cmd": base + args, "info": info, "notes": notes, "needs_input": needs_input,
                 "interactive": not used, "target_used": used})
    return plan

def _tool_command(key, target, outdir=None):
    plan = _tool_plan(key, target, outdir)
    return (plan["cmd"], plan["cwd"]) if plan else (None, None)

def _readme_head(root, lines=50):
    for name in ("README.md", "readme.md", "README.rst", "README.txt", "README"):
        p = Path(root) / name
        if p.is_file():
            try: return "\n".join(p.read_text(encoding="utf-8", errors="replace").splitlines()[:lines])
            except OSError: return ""
    return ""

def _tool_help(key):
    entry = TOOL_REGISTRY[key]
    base, cwd, script = _tool_base(key)
    if not base: return "tool not installed"
    parts = []
    info = None
    if script and script.endswith(".py") and cwd:
        info = _analyze_script(Path(cwd) / script)
        parts.append(f"entry script: {script}")
        if info["doc"]: parts.append(info["doc"])
        if info["options"]:
            parts.append("options detected in the source:")
            for o in info["options"]:
                tag = "required" if o["required"] else "optional"
                parts.append(f"  {', '.join(o['flags']):<28} {tag:<9} {o['help']}")
        if info["subcommands"]: parts.append("sub-commands: " + ", ".join(info["subcommands"]))
        if not info["argparse"]:
            parts.append("this tool reads input interactively" if info["interactive"] else "no argument parser found")
    if entry.get("pip") or (info and info["argparse"]):
        rc, out, err = run(base + ["--help"], timeout=45, cwd=cwd)
        text = (out + err).decode("utf-8", "replace").strip()
        if text: parts.append("\n--help output:\n" + text[-5000:])
    if cwd:
        readme = _readme_head(cwd)
        if readme: parts.append("\nREADME:\n" + readme)
    return "\n".join(parts) or "no usage information found"

def _syntax_check(path):
    compile(Path(path).read_text(encoding="utf-8", errors="replace"), str(path), "exec")

def _tool_diagnose(key):
    entry = TOOL_REGISTRY[key]
    base, cwd, script = _tool_base(key)
    lines = []
    if not base:
        return "not installed or no entry script found"
    lines.append(f"command base: {' '.join(base)}")
    lines.append(f"working dir: {cwd or os.getcwd()}")
    if script and script.endswith(".py") and cwd:
        try:
            _syntax_check(Path(cwd) / script)
            lines.append("syntax check: ok")
        except SyntaxError as e:
            lines.append(f"syntax check FAILED: {str(e)[:400]}")
    if cwd:
        miss = _missing_modules(Path(cwd))
        lines.append("missing modules: " + (", ".join(miss) if miss else "none"))
        lines.append("files: " + ", ".join(sorted(p.name for p in Path(cwd).iterdir() if not p.name.startswith("."))[:30]))
    return "\n".join(lines)

def _terminate(proc):
    if proc is None or proc.poll() is not None: return
    try:
        if hasattr(signal, "SIGCONT"): proc.send_signal(signal.SIGCONT)
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try: proc.kill()
        except Exception: pass

def _raise_interrupt(signum, frame):
    raise KeyboardInterrupt

def _set_tstp(handler):
    if not hasattr(signal, "SIGTSTP"): return None
    try: return signal.signal(signal.SIGTSTP, handler)
    except (ValueError, OSError): return None

def _strip_ansi(s):
    return re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07", "", s)

def _pty_run(cmd, cwd, env, feed=None):
    import pty, select, termios, tty, fcntl
    pid, fd = pty.fork()
    if pid == 0:
        try:
            if cwd: os.chdir(cwd)
            os.execvpe(cmd[0], cmd, env)
        except Exception as e:
            os.write(2, (str(e) + "\n").encode()); os._exit(127)
    sin, sout = sys.stdin.fileno(), sys.stdout.fileno()
    saved = None
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, fcntl.ioctl(sout, termios.TIOCGWINSZ, b"\0" * 8))
    except Exception:
        pass
    try:
        saved = termios.tcgetattr(sin)
        tty.setraw(sin)
    except Exception:
        saved = None
    chunks, watch_stdin, interrupted = [], True, False
    pending, produced = list(feed or []), False
    try:
        while True:
            r, _, _ = select.select([fd] + ([sin] if watch_stdin else []), [], [], 0.8 if pending else None)
            if not r:
                if pending and produced:
                    try: os.write(fd, (pending.pop(0) + "\n").encode())
                    except OSError: pending = []
                    produced = False
                continue
            if fd in r:
                try: data = os.read(fd, 4096)
                except OSError: data = b""
                if not data: break
                os.write(sout, data); chunks.append(data); produced = True
            if sin in r:
                data = os.read(sin, 1024)
                if not data: watch_stdin = False
                elif b"\x1a" in data: interrupted = True; break
                else:
                    try: os.write(fd, data)
                    except OSError: pass
    finally:
        if saved is not None:
            try: termios.tcsetattr(sin, termios.TCSADRAIN, saved)
            except Exception: pass
    if interrupted:
        try: os.kill(pid, signal.SIGTERM)
        except OSError: pass
    status, waited = 0, 0.0
    while True:
        try: done, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError: break
        if done: break
        time.sleep(0.1); waited += 0.1
        if interrupted and waited > 5:
            try: os.kill(pid, signal.SIGKILL)
            except OSError: pass
            waited = -1000
    return os.waitstatus_to_exitcode(status), b"".join(chunks).decode("utf-8", "replace"), interrupted

def _tool_run_once(cmd, cwd, env, feed, result):
    use_pty = os.name == "posix" and sys.stdin.isatty() and sys.stdout.isatty()
    if use_pty:
        try:
            code, text, intr = _pty_run(cmd, cwd, env, feed)
            return code, _strip_ansi(text), intr
        except (ImportError, OSError) as e:
            print(_c(f"  pty unavailable ({e}); using plain streaming", "93"))
    buf, proc = [], None
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.PIPE if feed else None,
                                text=True, encoding="utf-8", errors="replace", bufsize=1)
        if feed:
            try:
                proc.stdin.write("\n".join(feed) + "\n"); proc.stdin.flush(); proc.stdin.close()
            except OSError: pass
        for line in proc.stdout:
            sys.stdout.write(line); sys.stdout.flush(); buf.append(line)
        proc.wait()
        return proc.returncode, _strip_ansi("".join(buf)), False
    except KeyboardInterrupt:
        _terminate(proc)
        return 130, _strip_ansi("".join(buf)), True
    except FileNotFoundError as e:
        result["reason"] = f"executable not found: {e}"
        return 127, "", False
    except Exception as e:
        _terminate(proc)
        result["reason"] = str(e)
        return 1, _strip_ansi("".join(buf)), False

def _tool_run(key, target=None, extra=None, outdir=None, feed=None):
    entry = TOOL_REGISTRY[key]
    if not _tool_ready(key):
        return {"ok": False, "reason": "not ready — clone/install first"}
    plan = _tool_plan(key, target, outdir)
    if not plan:
        return {"ok": False, "reason": "no entry script found"}
    cmd, cwd = list(plan["cmd"]), plan["cwd"]
    if extra: cmd += list(extra)
    result = {"command": cmd, "cwd": cwd, "interactive": plan["interactive"], "notes": plan["notes"]}
    if cwd:
        root = Path(cwd)
        for n in plan["notes"]: print(_c(f"  note: {n}", "93"))
        if plan["script"] and plan["script"].endswith(".py"):
            try:
                _syntax_check(root / plan["script"])
            except SyntaxError as e:
                result.update({"ok": False, "reason": f"syntax error in tool: {str(e)[:500]}"})
                print(_c(f"  ✗ {result['reason']}", "91"))
                return result
        miss = _missing_modules(root)
        if miss:
            print(_c(f"  missing modules: {', '.join(miss)}", "93"))
            failed = _install_modules(miss)
            result["modules_failed"] = failed
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("TERM", "xterm-256color")
    if cwd:
        script_dir = str((Path(cwd) / plan["script"]).parent) if plan["script"] else cwd
        env["PYTHONPATH"] = os.pathsep.join(x for x in (cwd, script_dir, env.get("PYTHONPATH", "")) if x)
    tried = set()
    for attempt in range(4):
        print(_c("  $ " + " ".join(shlex.quote(t) for t in cmd), "90"))
        print(_c(f"  cwd: {cwd or os.getcwd()}\n", "90"))
        code, text, intr = _tool_run_once(cmd, cwd, env, feed, result)
        result.update({"ok": code == 0 and not intr, "returncode": code, "stdout": text[-200000:]})
        if intr:
            result["reason"] = "interrupted"; break
        if code == 0: break
        mods = [m.split(".")[0] for m in re.findall(r"No module named '([\w.]+)'", text)]
        mods = [m for m in mods if m not in tried and m not in _NO_INSTALL]
        if not mods: break
        tried.update(mods)
        print(_c(f"\n  tool needs missing module(s): {', '.join(mods)} — installing and retrying", "93"))
        if _install_modules(mods): break
    return result

def _show_options(info):
    if not info or not info["options"]:
        return
    print(_c("  Options this tool accepts:", "96"))
    for o in info["options"]:
        tag = "required" if o["required"] else "optional"
        print(f"    {', '.join(o['flags']):<28} {tag:<9} {o['help']}")

def tool_assistant(args):
    while True:
        section("TOOL ASSISTANT — External OSINT Tools")
        print("  Tools are cloned into .tools/ and run natively with live verbose output.\n")
        for k, v in sorted(TOOL_REGISTRY.items()):
            status = _c("READY", "92") if _tool_ready(k) else _c("NOT READY", "91")
            pip_hint = f" pip:{v['pip']}" if v.get("pip") else ""
            print(f"  [{k}] {v['name']:<20} ({v['category']:<10}) {status}{pip_hint}")
        print(f"  [{_c('b', '96')}] Back to main menu\n")
        choice = input(_c("Tool number (or 'b' to go back): ", "96")).strip().lower()
        if choice in ("b", "", "0"): return
        if choice not in TOOL_REGISTRY:
            print(_c("  Invalid selection.", "91")); time.sleep(1); continue
        entry = TOOL_REGISTRY[choice]
        action = input(_c("  [r] run  [h] usage  [d] diagnose  [u] reinstall/update  (default r): ", "96")).strip().lower() or "r"
        if action not in ("r", "h", "d", "u"):
            print(_c("  Invalid action.", "91")); continue
        if action == "u" or not _tool_ready(choice):
            section(f"{'UPDATING' if action == 'u' else 'INSTALLING'} {entry['name']}")
            result = _tool_clone(choice, force=(action == "u"))
            if not result.get("ok"):
                print(_c(f"  Clone/install failed: {str(result.get('reason', 'unknown'))[:900]}", "91"))
                if entry.get("repo"):
                    print(_c(f"  Manual: git clone {entry['repo']} {_tool_clone_dir(choice)}", "93"))
                elif entry.get("pip"):
                    print(_c(f"  Manual: pip install {entry['pip']}", "93"))
                input(_c("\n  Press Enter to return…", "90")); continue
            print(_c(f"  Ready: {result.get('path') or result.get('note')}", "92"))
            for w in result.get("warnings", []): print(_c(f"  Warning: {w[:400]}", "93"))
            if action == "u":
                input(_c("\n  Press Enter to return…", "90")); continue
        if action == "h":
            section(f"USAGE — {entry['name']}")
            print(_tool_help(choice))
            input(_c("\n  Press Enter to return…", "90")); continue
        if action == "d":
            section(f"DIAGNOSE — {entry['name']}")
            print(_tool_diagnose(choice))
            input(_c("\n  Press Enter to return…", "90")); continue
        target = ""
        if entry["run"] == "auto":
            target = input(_c("  Target (optional, Enter to skip): ", "96")).strip()
        elif "{target}" in entry["run"]:
            hint = {"username": "Username", "subdomain": "Domain (e.g. example.com)",
                    "email": "Email address", "phone": "Phone (E.164 or local)"}.get(entry["category"], "Target")
            target = input(_c(f"  {hint}: ", "96")).strip()
            if not target:
                print(_c("  Target required for this tool.", "91")); input(_c("  Enter...", "90")); continue
        outdir = (case_path(args.case) if args.case else TOOLS_DIR.parent) / "tool_output" / entry["clone_name"]
        plan = _tool_plan(choice, target, outdir)
        if not plan:
            print(_c("  Tool has no runnable entry script. Use [d] diagnose.", "91")); input(_c("  Enter...", "90")); continue
        extra = []
        extra_raw = input(_c("  Extra arguments (optional, e.g. --timeout 20): ", "96")).strip()
        if plan["needs_input"] and not extra_raw:
            for n in plan["notes"]: print(_c(f"  note: {n}", "93"))
            _show_options(plan["info"])
            extra_raw = input(_c("  This tool needs arguments. Type them (Enter to run without): ", "96")).strip()
        try: extra = shlex.split(extra_raw) if extra_raw else []
        except ValueError as e:
            print(_c(f"  Bad arguments: {e}", "91")); continue
        feed = []
        if plan["interactive"]:
            feed_raw = input(_c("  Lines to type automatically, separated by ';' (optional): ", "96")).strip()
            feed = [x.strip() for x in feed_raw.split(";")] if feed_raw else []
        section(f"RUNNING {entry['name']}")
        print(_c(f"  Target: {target or '(none)'}", "96"))
        print(_c("  Ctrl+Z stops the tool, saves the output to the case and returns.\n", "90"))
        prev = _set_tstp(_raise_interrupt)
        try:
            result = _tool_run(choice, target, extra, outdir, feed)
        finally:
            if prev is not None: _set_tstp(prev)
        if result.get("ok"):
            print(_c("\n  ✓ Tool completed successfully.", "92"))
        else:
            print(_c(f"\n  ✗ Tool reported: {str(result.get('reason', 'exit code ' + str(result.get('returncode', '?'))))[:600]}", "93"))
            if result.get("returncode") in (2, 64):
                print(_c("\n  This usually means wrong arguments. Tool usage:\n", "93"))
                print(_tool_help(choice))
        if outdir.exists() and any(outdir.iterdir()):
            print(_c(f"  Output files: {outdir}", "92"))
        if args.case:
            cp = case_path(args.case)
            stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
            out = cp / f"tool_{entry['name']}_{stamp}.json"
            write_json(out, {"tool": entry["name"], "target": target, "extra_args": extra, "typed_lines": feed,
                             "result": result, "checked_utc": now_iso()})
            add_case_event(args.case, "tool_run",
                           {"tool": entry["name"], "target": target, "ok": result.get("ok"), "file": str(out)})
            print(_c(f"  Saved: {out.name}", "92"))
        input(_c("\n  Press Enter to return to the tool list…", "90"))

def _re_menu(args):
    while True:
        section("REVERSE-ENGINEERING OSINT — Advanced Modules")
        items = [
            ("1","RE-1 — Domain takeover fingerprint"),
            ("2","RE-2 — JWT / token forensics"),
            ("3","RE-3 — APK / ZIP static analysis"),
            ("4","RE-4 — Office / OOXML macro hunt"),
            ("5","RE-5 — TLS certificate pivot"),
            ("6","RE-6 — JavaScript / script de-obfuscation"),
            ("7","RE-7 — Social / identifier pivot (self-powered)"),
            ("b","Back to main menu"),
        ]
        for k, v in items: print(f"    {_c(k.rjust(2), '96')}  {v}")
        print()
        ch = input(_c("  Select: ", "96")).strip().lower()
        if ch in ("b","back","0"): return
        try:
            if ch == "1":
                t = input(_c("  Domain: ", "96")).strip()
                if t: re_domain_takeover(argparse.Namespace(target=t, case=args.case))
            elif ch == "2":
                t = input(_c("  JWT string: ", "96")).strip()
                if t: re_jwt_analyzer(argparse.Namespace(token=t, case=args.case))
            elif ch == "3":
                t = input(_c("  Path to APK/ZIP: ", "96")).strip()
                if t: re_apk_static(argparse.Namespace(path=t, case=args.case))
            elif ch == "4":
                t = input(_c("  Path to Office file: ", "96")).strip()
                if t: re_office_macro(argparse.Namespace(path=t, case=args.case))
            elif ch == "5":
                t = input(_c("  Hostname or IP: ", "96")).strip()
                if t: re_ssl_pivot(argparse.Namespace(target=t, case=args.case))
            elif ch == "6":
                sub = input(_c("  (u) URL  or  (p) local file: ", "96")).strip().lower()
                if sub.startswith("u"):
                    t = input(_c("  URL: ", "96")).strip()
                    if t: re_js_deobfuscate(argparse.Namespace(url=t, path=None, case=args.case))
                else:
                    t = input(_c("  File path: ", "96")).strip()
                    if t: re_js_deobfuscate(argparse.Namespace(path=t, url=None, case=args.case))
            elif ch == "7":
                t = input(_c("  Username / email / @handle: ", "96")).strip()
                if t: re_social_pivot(argparse.Namespace(identifier=t, case=args.case))
            else: print(_c("  Invalid.", "91"))
        except SystemExit as e:
            print(_c(f"  {e}", "91"))
        except KeyboardInterrupt:
            print(_c("\n  Interrupted. Returning.", "92")); return
        except Exception as e:
            print(_c(f"  Error: {e}", "91"))
        input(_c("\n  Press Enter to continue…", "90"))


def timeline_view(args):
    section("CASE TIMELINE")
    p = _chain_path(args.case)
    if not p.exists(): print(_c("  No timeline found.", "91")); return
    try: events = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e: print(_c(f"  Error: {e}", "91")); return
    for i, ev in enumerate(events):
        print(_c(f"  [{i}] {ev.get('timestamp_utc','?')}  {ev.get('type','?')}", "96"))
        det = ev.get("details", {})
        if isinstance(det, dict):
            for k, v in det.items(): print(f"       {k}: {str(v)[:120]}")
    v = verify_chain(args.case)
    if v.get("ok"): print(_c(f"\n  Chain verified: {v['events']} events, head {v['head'][:16]}…", "92"))
    else: print(_c(f"\n  Chain BROKEN: {v.get('reason')}", "91"))

def case_summary(args):
    section("CASE SUMMARY")
    cp = case_path(args.case)
    files = sorted(p for p in cp.iterdir() if p.is_file() and not p.name.startswith("."))
    print(f"  Case: {args.case}")
    print(f"  Directory: {cp.resolve()}")
    print(f"  Files: {len(files)}")
    for f in files: print(f"    • {f.name}  ({f.stat().st_size:,} bytes)")
    v = verify_chain(args.case)
    if v.get("ok"): print(_c(f"  Timeline integrity: OK ({v['events']} events)", "92"))
    else: print(_c(f"  Timeline integrity: BROKEN - {v.get('reason')}", "91"))


_LAST_RESULT = {"payload": None, "kind": None}

class _Tee:
    def __init__(self, stream):
        self.stream = stream
        self.parts = []
    def write(self, s):
        self.parts.append(s)
        return self.stream.write(s)
    def flush(self):
        self.stream.flush()
    def isatty(self):
        return False

def _save_last_result():
    payload = _LAST_RESULT["payload"]
    if isinstance(payload, _Tee):
        payload = {"output": "".join(payload.parts), "saved_utc": now_iso()}
    if not payload:
        print(_c("\n  [Ctrl+Z] Nothing to save yet.", "93")); return
    try:
        active = ACTIVE_CASE_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        active = None
    if not active:
        print(_c("\n  [Ctrl+Z] No active case. Result not saved.", "93")); return
    cp = case_path(active)
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = cp / f"{_LAST_RESULT['kind'] or 'result'}_{stamp}.json"
    write_json(out, payload)
    add_case_event(active, "manual_save",
                   {"kind": _LAST_RESULT["kind"], "file": str(out), "sha256": sha256_file(out)})
    print(_c(f"\n  [Ctrl+Z] Saved to case '{active}': {out.name}", "92"))
    print(_c("  Returning to main menu…", "96"))
    time.sleep(0.6)

def _run_captured(kind, fn, ns):
    tee = _Tee(sys.stdout)
    _LAST_RESULT["kind"] = kind
    _LAST_RESULT["payload"] = tee
    with contextlib.redirect_stdout(tee):
        fn(ns)

def _ctrl_z_handler(signum, frame):
    _save_last_result()
    raise KeyboardInterrupt

try: signal.signal(signal.SIGTSTP, _ctrl_z_handler)
except (ValueError, AttributeError, OSError): pass

def _remember(kind, payload):
    _LAST_RESULT["kind"] = kind
    _LAST_RESULT["payload"] = payload


def main_menu(args):
    while True:
        banner()
        print("  " + _c("═" * 76, "90"))
        print(_c("  MAIN MENU", "1;96").center(80))
        print("  " + _c("═" * 76, "90"))
        items = [
            ("1", "Investigate a suspicious link"),
            ("2", "Batch link scan (file)"),
            ("3", "IP reconnaissance"),
            ("4", "Phone number reconnaissance"),
            ("5", "Analyze email headers (.eml)"),
            ("6", "Analyze document metadata"),
            ("7", "Analyze image EXIF / metadata"),
            ("8", "Batch image EXIF scan"),
            ("9", "Analyze WhatsApp export"),
            ("10","Analyze Instagram export (JSON)"),
            ("11","Analyze Telegram export (JSON)"),
            ("12","Victim support & reporting channels"),
            ("13","Tool Assistant (external OSINT)"),
            ("14","Reverse-Engineering OSINT (7 modules)"),
            ("15","View case timeline"),
            ("16","Case summary"),
            ("17","Switch case"),
            ("0", "Exit"),
        ]
        for k, v in items: print(f"    {_c(k.rjust(2), '96')}  {v}")
        print()
        print(_c("  Shortcut: Ctrl+Z inside a result saves to the case and returns here.", "90"))
        print()
        choice = input(_c("  Select: ", "96")).strip()
        if choice == "0":
            print(_c("\n  Stay safe. Evidence collected lawfully.", "92")); break
        try:
            if choice == "1":
                u = input(_c("  URL: ", "96")).strip()
                if u: _run_captured("investigate_link", investigate_link, argparse.Namespace(url=u, case=args.case, deep=True, no_cache=False))
            elif choice == "2":
                p = input(_c("  File with URLs: ", "96")).strip()
                if p: _run_captured("link_batch", link_batch, argparse.Namespace(input=p, case=args.case, deep=False, no_cache=False))
            elif choice == "3":
                ip = input(_c("  IP: ", "96")).strip()
                if ip: _run_captured("ip_recon", ip_recon, argparse.Namespace(ip=ip, case=args.case))
            elif choice == "4":
                ph = input(_c("  Phone: ", "96")).strip()
                if ph: _run_captured("phone_recon", phone_recon, argparse.Namespace(phone=ph, case=args.case))
            elif choice == "5":
                p = input(_c("  Path to .eml: ", "96")).strip()
                if p: _run_captured("analyze_eml", analyze_eml, argparse.Namespace(path=p, case=args.case))
            elif choice == "6":
                p = input(_c("  Path to document: ", "96")).strip()
                if p: _run_captured("analyze_document", analyze_document, argparse.Namespace(path=p, case=args.case))
            elif choice == "7":
                p = input(_c("  Path to image: ", "96")).strip()
                if p: _run_captured("analyze_metadata", analyze_metadata, argparse.Namespace(path=p, case=args.case, geocode=True))
            elif choice == "8":
                p = input(_c("  Directory: ", "96")).strip()
                if p: _run_captured("batch_exif", batch_exif, argparse.Namespace(path=p, case=args.case, geocode=True))
            elif choice == "9":
                p = input(_c("  WhatsApp .txt export: ", "96")).strip()
                if p: _run_captured("analyze_whatsapp", analyze_whatsapp, argparse.Namespace(path=p, case=args.case, sensitivity="high"))
            elif choice == "10":
                p = input(_c("  Instagram JSON: ", "96")).strip()
                if p: _run_captured("analyze_insta", analyze_insta, argparse.Namespace(path=p, case=args.case, sensitivity="high"))
            elif choice == "11":
                p = input(_c("  Telegram JSON: ", "96")).strip()
                if p: _run_captured("analyze_telegram", analyze_telegram, argparse.Namespace(path=p, case=args.case, sensitivity="high"))
            elif choice == "12":
                cc = input(_c("  Country (bd/us/uk/eu/in/au): ", "96")).strip().lower()
                _run_captured("victim_support", victim_support, argparse.Namespace(country=cc, case=args.case))
            elif choice == "13": tool_assistant(argparse.Namespace(case=args.case))
            elif choice == "14": _re_menu(args)
            elif choice == "15": timeline_view(argparse.Namespace(case=args.case))
            elif choice == "16": case_summary(argparse.Namespace(case=args.case))
            elif choice == "17": args.case = prompt_case_name()
            else: print(_c("  Invalid selection.", "91"))
        except KeyboardInterrupt:
            print(_c("\n  [Ctrl+Z] Result saved. Returning to main menu.", "92"))
        except SystemExit as e:
            print(_c(f"  {e}", "91"))
        except Exception as e:
            print(_c(f"  Error: {e}", "91"))
        if choice not in ("14","13"):
            input(_c("\n  Press Enter to return…", "90"))


def build_parser():
    p = argparse.ArgumentParser(prog=APP, add_help=False)
    sub = p.add_subparsers(dest="cmd")
    for name, ad in [
        ("link", {"url":str}),
        ("link-batch", {"input":str}),
        ("ip", {"ip":str}),
        ("phone", {"phone":str}),
        ("eml", {"path":str}),
        ("doc", {"path":str}),
        ("meta", {"path":str}),
        ("batch-exif", {"path":str}),
        ("whatsapp", {"path":str}),
        ("insta", {"path":str}),
        ("telegram", {"path":str}),
        ("victim", {"country":str}),
        ("timeline", {"case":str}),
        ("summary", {"case":str}),
        ("re-domain-takeover", {"target":str}),
        ("re-jwt", {"token":str}),
        ("re-apk", {"path":str}),
        ("re-office", {"path":str}),
        ("re-ssl", {"target":str}),
        ("re-social", {"identifier":str}),
    ]:
        a = sub.add_parser(name, add_help=False)
        for k, t in ad.items(): a.add_argument(k, type=t)
        if name not in ("timeline","summary"):
            a.add_argument("--case", default=None)
        if name in ("link","link-batch"):
            a.add_argument("--deep", action="store_true")
            a.add_argument("--no-cache", action="store_true")
        if name in ("meta","batch-exif"):
            a.add_argument("--geocode", action="store_true")
        if name in ("whatsapp","insta","telegram"):
            a.add_argument("--sensitivity", default="high")
    a = sub.add_parser("re-js", add_help=False)
    a.add_argument("--path", default=None); a.add_argument("--url", default=None); a.add_argument("--case", default=None)
    sub.add_parser("tools", add_help=False).add_argument("--case", default=None)
    return p

def main():
    require_authorized_use()
    args = build_parser().parse_args()
    if args.cmd is None:
        args.case = prompt_case_name()
        try: main_menu(args)
        except KeyboardInterrupt: print(_c("\n\n  Interrupted. Stay safe.", "92"))
        return
    if not getattr(args, "case", None):
        args.case = prompt_case_name()
    dispatch = {
        "link": investigate_link, "link-batch": link_batch, "ip": ip_recon,
        "phone": phone_recon, "eml": analyze_eml, "doc": analyze_document,
        "meta": analyze_metadata, "batch-exif": batch_exif,
        "whatsapp": analyze_whatsapp, "insta": analyze_insta,
        "telegram": analyze_telegram, "victim": victim_support,
        "tools": tool_assistant, "timeline": timeline_view, "summary": case_summary,
        "re-domain-takeover": re_domain_takeover, "re-jwt": re_jwt_analyzer,
        "re-apk": re_apk_static, "re-office": re_office_macro,
        "re-ssl": re_ssl_pivot, "re-js": re_js_deobfuscate,
        "re-social": re_social_pivot,
    }
    fn = dispatch.get(args.cmd)
    if fn:
        try: fn(args)
        except KeyboardInterrupt: print(_c("\n  Interrupted.", "92"))
    else: build_parser().print_help()

if __name__ == "__main__":
    main()
