/// Every word the demo shows, in one place, in both languages.
///
/// The technical names stay as they are in both: `GuardedScreen`,
/// `Threat.developer`, `usb-debugging`, `Settings.Global.ADB_ENABLED`, the
/// command lines. Only the words around them are translated.
library;

import 'package:flutter/widgets.dart';

enum DemoLanguage {
  en('en'),
  ar('ar');

  const DemoLanguage(this.code);

  final String code;

  static DemoLanguage fromCode(String? code) =>
      code != null && code.toLowerCase().startsWith('ar')
          ? DemoLanguage.ar
          : DemoLanguage.en;
}

/// The strings for one language.
class DemoStrings {
  const DemoStrings(this.language);

  final DemoLanguage language;

  bool get isArabic => language == DemoLanguage.ar;

  TextDirection get direction =>
      isArabic ? TextDirection.rtl : TextDirection.ltr;

  /// The language name to show on the switch: the other one.
  String get otherLanguageName => isArabic ? 'English' : 'العربية';

  String call(String key) =>
      (isArabic ? arabic : english)[key] ?? english[key] ?? key;

  /// Shorthand for [call].
  String operator [](String key) => call(key);

  static const Map<String, String> english = <String, String>{
    'app.title': 'secure_app demo',
    // gate controls
    'gate.title': 'Screen gate',
    'gate.blurb':
        'Every switch here drives GuardedScreen, its controller and the platform '
            'stream. Nothing is simulated.',
    'gate.overlay': 'Overlay protection',
    'gate.overlaySub':
        'Another app drawn over this window covers the screen and refuses taps '
            '(Android).',
    'gate.lock': 'Lock in the background',
    'gate.lockSub':
        'Leaving the app covers the screen, and it stays covered until it is '
            'unlocked.',
    'gate.ask': 'Ask before unlocking',
    'gate.askSub':
        'Returning asks, and a refusal leaves the screen covered. Off returns '
            'without asking.',
    'gate.scope': 'Scope',
    'gate.scopeSingle': 'One screen',
    'gate.scopeWhole': 'Whole app',
    'gate.locked': 'Locked',
    'gate.obscured': 'Obscured',
    'gate.yes': 'yes',
    'gate.no': 'no',
    'gate.overlayWord': 'Overlay',
    'gate.lockWord': 'Background lock',
    'gate.askWord': 'Unlock question',
    'gate.on': 'on',
    'gate.off': 'off',
    'gate.scopeSingleWord': 'one screen',
    'gate.scopeWholeWord': 'whole app',
    'gate.openProtected': 'Protected screen',
    'gate.openUnprotected': 'Unprotected screen',
    // developer row
    'dev.title': 'Developer mode on this device',
    'dev.description':
        'Read from the device integrity result, not set by the demo: both values '
            'come from Settings.Global on the phone. Read at launch, on every '
            'return to the app, and by the button.',
    'dev.button': 'Read it again',
    'dev.reading': 'Reading…',
    'dev.developerOptions': 'Developer options',
    'dev.usbDebugging': 'USB debugging',
    'dev.finding': 'Integrity finding',
    'dev.none': 'none',
    'dev.notRead': 'not read yet',
    'dev.on': 'ON',
    'dev.off': 'off',
    // screens
    'protected.title': 'Protected screen',
    'protected.whole':
        'Whole-app mode: the gate wraps the whole app, so this screen is covered '
            'by the app-level guard.',
    'protected.single':
        'One-screen mode: only this screen is wrapped. Go back and the app around '
            'it is not guarded at all.',
    'unprotected.title': 'Unprotected screen',
    'unprotected.body':
        'This screen is not wrapped in GuardedScreen. In one-screen mode it never '
            'covers: send the app to the background or draw another app over it and '
            'nothing happens here, while the protected screen covers. In whole-app '
            'mode the app-level guard covers it like every other screen.',
    'sensitive.card': 'Card number',
    'sensitive.cardValue': '4111 1111 1111 1111',
    'sensitive.balance': 'Balance',
    'sensitive.balanceValue': 'EGP 84,120.55',
    'sensitive.transfer': 'Transfer',
    'sensitive.transferValue': 'EGP 12,000.00 to the account ending 9931',
    // covers and prompts
    'overlay.title': 'Another app is drawn over this screen',
    'overlay.body': 'Input is blocked until it goes away.',
    'unlock.title': 'Unlock this screen?',
    'unlock.body':
        'The app covered its screen when it went to the background. Unlock to '
            'carry on, or stay covered.',
    'unlock.stay': 'Stay covered',
    'unlock.unlock': 'Unlock',
    // sections
    's1.title': '1. Redacting logger',
    's1.desc':
        'Logs a payment call with an Authorization header, a card number in the '
            'body and a phone number in the URL. The panel shows exactly what the '
            'sink received.',
    's1.button': 'Log the call',
    's1.empty': 'No lines logged yet.',
    's2.title': '2. dio interceptor',
    's2.desc':
        'A real request to jsonplaceholder.typicode.com through SecureDioLogger, '
            'with a token in the query string and a bearer header. Needs network '
            'access.',
    's2.button': 'Make the request',
    's2.empty': 'No request made yet.',
    's3.title': '3. Device integrity',
    's3.desc':
        'Runs isCompromised() and lists every signal with the side that found it. '
            'If the native channel is not available on this platform, the panel '
            'says so.',
    's3.button': 'Check this device',
    's3.checking': 'Checking…',
    's4.title': '4. Screen guard',
    's4.desc':
        'FLAG_SECURE on Android, a cover on iOS. Counts screenshots taken while '
            'the app is open (Android: MediaStore observer, iOS: screenshot '
            'notification).',
    's4.enable': 'Enable screen protection',
    's4.disable': 'Disable screen protection',
    's4.state': 'Screen protection',
    's4.active': 'ACTIVE',
    's4.off': 'off',
    's4.screenshots': 'Screenshots detected',
    's5.title': '5. Guard file and its dio interceptor',
    's5.desc':
        'The same pattern an app ships: one SecureAppGuard built on the package '
            'exports, and GuardDioInterceptor wired into dio. This runs a request '
            'and a failing request through it, with a card number and a token in '
            'the payload.',
    's5.button': 'Run the guard interceptor',
    's5.empty': 'Nothing logged yet.',
    's6.title': '6. How to scan this app',
    's6.desc':
        'From this project directory, with the package resolved by flutter pub get:',
    's7.title': '7. Threat response policy',
    's7.desc': 'The same device, five policies: the four environments the package ships, '
        'and one built from scratch. Production stops on root, hooking, a '
        'debugger or tampering, and takes the transfer and card screens offline '
        'on a VPN. Staging never stops the app and only takes them offline on '
        'root or hooking. Test, for QA, allows a debugger and an emulator. '
        'Development allows everything. staging-eu has a name the app chose, a '
        'threat it declared (card-skimmer), and a signal from its own detector. '
        'Simulate a screenshot reports one through watch(): a new decision '
        'arrives without anyone polling.',
    's7.apply': 'Apply all five policies',
    's7.evaluating': 'Evaluating…',
    's7.simulate': 'Simulate a screenshot',
    's8.title': '8. Per-screen protection',
    's8.desc': 'FLAG_SECURE on one screen, not the whole app. The button pushes a '
        'protected route: protection goes on when it opens and off when it is '
        'popped, and the panel shows which screens are protected and whether '
        'the flag is on.',
    's8.open': 'Open the card screen',
    'card.title': 'Card details',
    'card.number': 'Card number  4111 1111 1111 1111',
    'card.cvv': 'CVV  737',
    'card.body':
        'This screen is protected, the rest of the app is not. On Android it is '
            'blank in a screenshot or a screen recording; on iOS the app switcher '
            'snapshot is covered. Pop it and the protection goes off again.',
    // panels
    'panel.noDecision': 'No decision yet. Run the policies on this device.',
    'panel.nothingDetected': 'nothing detected',
    'panel.available': 'available',
    'panel.offline': 'OFFLINE',
    'panel.notChecked': 'not checked',
    'panel.notCheckedYet': 'Not checked yet.',
    'panel.compromised': 'COMPROMISED',
    'panel.noCompromise': 'No compromise signals. What is below is a finding.',
    'panel.notFullyChecked': 'NOT FULLY CHECKED',
    'panel.clean': 'No signals. The device looks clean.',
    'panel.sources': 'sources that answered',
    'panel.none': '(none)',
    'panel.signal': 'signal',
    'panel.protecting': 'protecting',
    'panel.flagOn': 'flag on',
    'panel.screens': 'screens',
    'panel.wholeApp': 'whole app',
    'panel.simulated': 'simulated in the demo',
  };

  static const Map<String, String> arabic = <String, String>{
    'app.title': 'secure_app demo',
    'gate.title': 'بوابة الشاشة',
    'gate.blurb':
        'كل مفتاح هنا يشغّل GuardedScreen ومتحكّمها وإشارة النظام. لا شيء محاكى.',
    'gate.overlay': 'الحماية من الطبقة العائمة',
    'gate.overlaySub':
        'أي تطبيق يُرسم فوق هذه النافذة يغطي الشاشة ويمنع اللمس (أندرويد).',
    'gate.lock': 'القفل في الخلفية',
    'gate.lockSub': 'الخروج من التطبيق يغطي الشاشة، وتبقى مغطاة حتى تُفتح.',
    'gate.ask': 'السؤال قبل الفتح',
    'gate.askSub':
        'العودة تسأل، والرفض يبقي الشاشة مغطاة. وإذا أُوقف تعود بلا سؤال.',
    'gate.scope': 'النطاق',
    'gate.scopeSingle': 'شاشة واحدة',
    'gate.scopeWhole': 'التطبيق كله',
    'gate.locked': 'مقفلة',
    'gate.obscured': 'مغطاة',
    'gate.yes': 'نعم',
    'gate.no': 'لا',
    'gate.overlayWord': 'الطبقة العائمة',
    'gate.lockWord': 'قفل الخلفية',
    'gate.askWord': 'سؤال الفتح',
    'gate.on': 'مفعّل',
    'gate.off': 'متوقف',
    'gate.scopeSingleWord': 'شاشة واحدة',
    'gate.scopeWholeWord': 'التطبيق كله',
    'gate.openProtected': 'الشاشة المحمية',
    'gate.openUnprotected': 'شاشة غير محمية',
    'dev.title': 'وضع المطوّر على هذا الجهاز',
    'dev.description':
        'تُقرأ من نتيجة فحص سلامة الجهاز، لا يضبطها العرض: كلتا القيمتين من '
            'Settings.Global على الهاتف. تُقرأ عند التشغيل وعند كل عودة إلى '
            'التطبيق وبالزر.',
    'dev.button': 'اقرأها مرة أخرى',
    'dev.reading': 'جارٍ القراءة…',
    'dev.developerOptions': 'خيارات المطوّر',
    'dev.usbDebugging': 'تصحيح USB',
    'dev.finding': 'ما وجده فحص السلامة',
    'dev.none': 'لا شيء',
    'dev.notRead': 'لم تُقرأ بعد',
    'dev.on': 'مفعّل',
    'dev.off': 'متوقف',
    'protected.title': 'الشاشة المحمية',
    'protected.whole':
        'وضع التطبيق كله: البوابة تحيط التطبيق كله، فهذه الشاشة مغطاة بحماية '
            'التطبيق.',
    'protected.single':
        'وضع الشاشة الواحدة: هذه الشاشة وحدها محاطة بالحماية. ارجع للخلف فالتطبيق '
            'حولها غير محمي إطلاقًا.',
    'unprotected.title': 'شاشة غير محمية',
    'unprotected.body':
        'هذه الشاشة ليست داخل GuardedScreen. في وضع الشاشة الواحدة لا تُغطى أبدًا: '
            'انقل التطبيق إلى الخلفية أو ارسم تطبيقًا آخر فوقه فلا يحدث شيء هنا، '
            'بينما تُغطى الشاشة المحمية. وفي وضع التطبيق كله تغطيها حماية التطبيق '
            'مثل بقية الشاشات.',
    'sensitive.card': 'رقم البطاقة',
    'sensitive.cardValue': '4111 1111 1111 1111',
    'sensitive.balance': 'الرصيد',
    'sensitive.balanceValue': '84,120.55 ج.م',
    'sensitive.transfer': 'تحويل',
    'sensitive.transferValue': '12,000.00 ج.م إلى الحساب المنتهي بـ 9931',
    'overlay.title': 'تطبيق آخر مرسوم فوق هذه الشاشة',
    'overlay.body': 'الإدخال ممنوع حتى يزول.',
    'unlock.title': 'فتح هذه الشاشة؟',
    'unlock.body':
        'غطّى التطبيق شاشته عند انتقاله إلى الخلفية. افتحها للمتابعة، أو أبقها '
            'مغطاة.',
    'unlock.stay': 'أبقها مغطاة',
    'unlock.unlock': 'افتح',
    's1.title': '١. سجل يحجب الأسرار',
    's1.desc':
        'يسجّل اتصال دفع فيه ترويسة Authorization ورقم بطاقة في الجسم ورقم هاتف في '
            'الرابط. اللوحة تعرض ما وصل إلى المخرج بالضبط.',
    's1.button': 'سجّل الاتصال',
    's1.empty': 'لا سطور بعد.',
    's2.title': '٢. معترض dio',
    's2.desc':
        'طلب حقيقي إلى jsonplaceholder.typicode.com عبر SecureDioLogger، فيه رمز في '
            'الرابط وترويسة bearer. يحتاج اتصالًا بالشبكة.',
    's2.button': 'أرسل الطلب',
    's2.empty': 'لا طلب بعد.',
    's3.title': '٣. سلامة الجهاز',
    's3.desc':
        'يشغّل isCompromised() ويسرد كل إشارة والجهة التي وجدتها. وإذا لم تكن القناة '
            'الأصلية متاحة على هذه المنصة قالت اللوحة ذلك.',
    's3.button': 'افحص هذا الجهاز',
    's3.checking': 'جارٍ الفحص…',
    's4.title': '٤. حماية الشاشة',
    's4.desc':
        'FLAG_SECURE على أندرويد وغطاء على iOS. يعدّ اللقطات المأخوذة أثناء فتح '
            'التطبيق (أندرويد: مراقب MediaStore، iOS: إشعار اللقطة).',
    's4.enable': 'شغّل حماية الشاشة',
    's4.disable': 'أوقف حماية الشاشة',
    's4.state': 'حماية الشاشة',
    's4.active': 'مفعّلة',
    's4.off': 'متوقفة',
    's4.screenshots': 'لقطات مرصودة',
    's5.title': '٥. ملف الحماية ومعترض dio',
    's5.desc':
        'النمط نفسه الذي يشحنه تطبيق: SecureAppGuard واحد مبني على صادرات الحزمة، '
            'وGuardDioInterceptor موصول بـ dio. يشغّل طلبًا وطلبًا فاشلًا عبره، وفي '
            'الحمولة رقم بطاقة ورمز.',
    's5.button': 'شغّل معترض الحماية',
    's5.empty': 'لا شيء مسجّل بعد.',
    's6.title': '٦. كيف تفحص هذا التطبيق',
    's6.desc': 'من مجلد المشروع هذا، بعد أن يحلّ flutter pub get الحزمة:',
    's7.title': '٧. سياسة الاستجابة للتهديدات',
    's7.desc': 'الجهاز نفسه، خمس سياسات: البيئات الأربع التي تشحنها الحزمة، وواحدة مبنية من '
        'الصفر. الإنتاج يتوقف على root أو hooking أو منقّح أو تلاعب، ويوقف شاشتي '
        'التحويل والبطاقة على VPN. التدقيق (staging) لا يوقف التطبيق أبدًا ويوقفها '
        'فقط على root أو hooking. الاختبار (test) يسمح بالمنقّح والمحاكي. التطوير '
        'يسمح بكل شيء. staging-eu باسم اختاره التطبيق وتهديد أعلنه '
        '(card-skimmer) وإشارة من كاشفه. زر محاكاة لقطة يبلّغ عنها عبر watch(): '
        'يصل قرار جديد بلا استعلام.',
    's7.apply': 'طبّق السياسات الخمس',
    's7.evaluating': 'جارٍ التقييم…',
    's7.simulate': 'حاكِ لقطة شاشة',
    's8.title': '٨. حماية شاشة بعينها',
    's8.desc':
        'FLAG_SECURE على شاشة واحدة لا على التطبيق كله. الزر يفتح مسارًا محميًا: '
            'الحماية تعمل عند فتحه وتُطفأ عند إغلاقه، واللوحة تعرض الشاشات المحمية '
            'وهل العلامة مفعّلة.',
    's8.open': 'افتح شاشة البطاقة',
    'card.title': 'تفاصيل البطاقة',
    'card.number': 'رقم البطاقة  4111 1111 1111 1111',
    'card.cvv': 'CVV  737',
    'card.body':
        'هذه الشاشة محمية وما حولها في التطبيق ليس كذلك. على أندرويد تظهر فارغة في '
            'لقطة الشاشة أو تسجيل الشاشة، وعلى iOS يُغطى ما يلتقطه مبدّل التطبيقات. '
            'أغلقها فتعود الحماية إلى الانطفاء.',
    'panel.noDecision': 'لا قرار بعد. شغّل السياسات على هذا الجهاز.',
    'panel.nothingDetected': 'لم يُكتشف شيء',
    'panel.available': 'متاح',
    'panel.offline': 'متوقف',
    'panel.notChecked': 'لم يُفحص',
    'panel.notCheckedYet': 'لم يُفحص بعد.',
    'panel.compromised': 'مخترق',
    'panel.noCompromise': 'لا إشارات اختراق. ما بالأسفل ملاحظة لا اختراق.',
    'panel.notFullyChecked': 'لم يُفحص بالكامل',
    'panel.clean': 'لا إشارات. يبدو الجهاز سليمًا.',
    'panel.sources': 'المصادر التي أجابت',
    'panel.none': '(لا شيء)',
    'panel.signal': 'إشارة',
    'panel.protecting': 'محمي',
    'panel.flagOn': 'العلامة مفعّلة',
    'panel.screens': 'الشاشات',
    'panel.wholeApp': 'التطبيق كله',
    'panel.simulated': 'محاكاة داخل العرض',
  };
}

/// Makes the strings available to every widget under it.
class DemoLocale extends InheritedWidget {
  const DemoLocale({super.key, required this.strings, required super.child});

  final DemoStrings strings;

  static DemoStrings of(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<DemoLocale>()?.strings ??
      const DemoStrings(DemoLanguage.en);

  @override
  bool updateShouldNotify(DemoLocale oldWidget) =>
      oldWidget.strings.language != strings.language;
}
