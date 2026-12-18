/*!
 * Before You Tap — example messages for the demo and the practice game.
 * All messages, names, numbers and web addresses are made up for teaching.
 * The links are never clickable inside the app.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BeforeYouTapSamples = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const SAMPLES = [
    {
      id: 'paypal', lang: 'en', scam: true, sender: 'PayPal',
      label: { en: 'Fake account alert', vi: 'Cảnh báo tài khoản giả' },
      text: 'PayPal: Your account has been limited due to unusual activity. Verify your identity within 24 hours to avoid permanent suspension: https://paypal.account-verify-center.top/secure',
      lesson: {
        en: 'The link only starts with “paypal” — the real website is account-verify-center.top. Read web addresses from the right.',
        vi: 'Link chỉ bắt đầu bằng chữ “paypal” — trang thật là account-verify-center.top. Hãy đọc tên miền từ phải sang trái.'
      }
    },
    {
      id: 'toll', lang: 'en', scam: true, sender: '+1 (555) 010-0199',
      label: { en: 'Unpaid toll', vi: 'Nợ phí cầu đường' },
      text: 'TOLL SERVICES: You have an unpaid toll balance of $6.99. To avoid a late fee of $50 and suspension of your driving privileges, pay by 11:59 PM today: https://tollpay-services.xyz/pay',
      lesson: {
        en: 'Small amount + big threat + payment link. Toll agencies don’t threaten your licence over $6.99 by text.',
        vi: 'Số tiền nhỏ + lời đe dọa lớn + link thanh toán. Không đơn vị thu phí nào dọa tước bằng lái vì 6,99 USD qua tin nhắn.'
      }
    },
    {
      id: 'vi-police', lang: 'vi', scam: true, sender: '+84 9xx xxx xxx',
      label: { en: 'Fake police (Vietnamese)', vi: 'Giả danh công an' },
      text: 'Cong an quan thong bao: Anh/chi co lien quan den mot vu an rua tien. Yeu cau chuyen toan bo so du vao tai khoan tam giu cua co quan dieu tra de xac minh. Khong duoc tiet lo voi nguoi than.',
      gloss: 'District police notice: You are linked to a money-laundering case. Transfer your entire balance to the investigation agency’s holding account for verification. Do not tell your relatives.',
      lesson: {
        en: 'Police never ask you to move money into a “holding account”, and never tell you to hide it from family. Typed without accents to dodge filters — Before You Tap still reads it.',
        vi: 'Công an không bao giờ bắt chuyển tiền vào “tài khoản tạm giữ” hay dặn giấu người nhà. Tin viết không dấu để lách bộ lọc — Before You Tap vẫn đọc được.'
      }
    },
    {
      id: 'google-code', lang: 'en', scam: false, sender: 'Google',
      label: { en: 'Real security code', vi: 'Mã bảo mật thật' },
      text: 'G-482913 is your Google verification code. Don’t share this code with anyone. Google will never call you to ask for it.',
      lesson: {
        en: 'Real code messages tell you NOT to share the code. Scams ask you to send it.',
        vi: 'Tin nhắn mã thật luôn dặn bạn KHÔNG chia sẻ mã. Tin lừa thì đòi bạn gửi mã.'
      }
    },
    {
      id: 'job', lang: 'en', scam: true, sender: '+1 (555) 010-0142',
      label: { en: 'Too-good job offer', vi: 'Việc nhẹ lương cao' },
      text: 'Hi! I’m Emma from TalentHub. We have a remote part-time job: like and review products online and earn $300-$800 per day. No experience needed. Contact our manager on WhatsApp: +1 555 010 0177',
      lesson: {
        en: 'Unsolicited job + money for “liking” products + move to WhatsApp = task scam.',
        vi: 'Mời việc không hỏi trước + trả tiền để “like” sản phẩm + rủ sang WhatsApp = lừa đảo nhiệm vụ.'
      }
    },
    {
      id: 'vi-evn', lang: 'vi', scam: true, sender: 'EVN',
      label: { en: 'Power cut threat (Vietnamese)', vi: 'Dọa cắt điện' },
      text: 'EVN thông báo: Quý khách chưa thanh toán tiền điện tháng 12. Điện sẽ bị cắt trong 2 giờ tới. Vui lòng thanh toán ngay tại: http://evn-thanhtoan.top',
      gloss: 'EVN notice: You haven’t paid December’s electricity bill. Your power will be cut in the next 2 hours. Please pay now at: http://evn-thanhtoan.top',
      lesson: {
        en: 'EVN’s real website is evn.com.vn. A two-hour deadline and a .top link are giveaways.',
        vi: 'Website thật của EVN là evn.com.vn. Hạn chót 2 giờ và link đuôi .top là dấu hiệu rõ ràng.'
      }
    },
    {
      id: 'amazon-real', lang: 'en', scam: false, sender: 'Amazon',
      label: { en: 'Real delivery update', vi: 'Thông báo giao hàng thật' },
      text: 'Amazon: Your package with 2 items was delivered to your front door. Track your orders at https://www.amazon.com/your-orders',
      lesson: {
        en: 'No pressure, no payment, and the link goes to amazon.com itself. Still, opening the app is always the safest way to check.',
        vi: 'Không hối thúc, không đòi tiền, link dẫn đúng về amazon.com. Dù vậy, mở ứng dụng vẫn là cách kiểm tra an toàn nhất.'
      }
    },
    {
      id: 'mum', lang: 'en', scam: true, sender: '+44 7700 900123',
      label: { en: '“Hi Mum” new number', vi: '“Mẹ ơi, con đổi số”' },
      text: 'Hi Mum, it’s me. I dropped my phone in water so this is my new number. Can you text me on WhatsApp? I need to pay a bill urgently and my banking app is locked',
      lesson: {
        en: 'Call your child on their OLD number before doing anything.',
        vi: 'Hãy gọi vào số CŨ của con trước khi làm bất cứ điều gì.'
      }
    },
    {
      id: 'vi-otp-real', lang: 'vi', scam: false, sender: 'Bank OTP',
      label: { en: 'Real bank OTP (Vietnamese)', vi: 'OTP ngân hàng thật' },
      text: 'Mã OTP của Quý khách là 381294 để xác thực giao dịch chuyển khoản 2.000.000 VND. Tuyệt đối KHÔNG cung cấp mã OTP cho bất kỳ ai, kể cả nhân viên ngân hàng.',
      gloss: 'Your OTP is 381294 to confirm a 2,000,000 VND transfer. NEVER give this OTP to anyone, including bank staff.',
      lesson: {
        en: 'A real OTP comes right after YOU start a transaction, and it warns you never to share it.',
        vi: 'OTP thật chỉ đến ngay sau khi CHÍNH BẠN thực hiện giao dịch, và luôn dặn không chia sẻ.'
      }
    },
    {
      id: 'apple-lookalike', lang: 'en', scam: true, sender: 'Apple ID',
      label: { en: 'Look-alike letters', vi: 'Chữ cái giả' },
      text: 'Аpple ID: Your account was used to sign in on a new iPhone. If this wasn’t you, confirm your details at https://аpple-id-support.com',
      lesson: {
        en: 'The “А” in Аpple is a Cyrillic letter. Your eyes can’t tell — Before You Tap can.',
        vi: 'Chữ “А” trong Аpple là chữ cái tiếng Nga. Mắt thường khó thấy — Before You Tap thì thấy.'
      }
    }
  ];

  // Order used by the practice game (mixes scams and real messages).
  const PRACTICE_ORDER = ['paypal', 'google-code', 'vi-police', 'toll', 'amazon-real', 'job', 'vi-otp-real', 'mum', 'vi-evn', 'apple-lookalike'];

  // Examples shown as quick buttons on the Check screen.
  const QUICK_EXAMPLES = ['paypal', 'toll', 'vi-police', 'apple-lookalike', 'google-code'];

  const byId = (id) => SAMPLES.find((s) => s.id === id);

  return { SAMPLES, PRACTICE_ORDER, QUICK_EXAMPLES, byId };
});
