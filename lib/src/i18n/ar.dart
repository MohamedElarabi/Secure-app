/// Arabic message catalogue (Egyptian technical Arabic).
///
/// Code identifiers, flags, file names and MASVS ids stay in English on
/// purpose, because that is how developers search for them.
const Map<String, String> arStrings = <String, String>{
  // ---------------------------------------------------------------- check names
  'check.SA-SECRET.title': 'أسرار مكتوبة في الكود',
  'check.SA-STORAGE.title': 'تخزين التوكنز بشكل غير آمن',
  'check.SA-ANDROID.title': 'ملف AndroidManifest',
  'check.SA-IOS.title': 'ملف Info.plist',
  'check.SA-DEPS.title': 'المكتبات والاعتماديات',
  'check.SA-FIREBASE.title': 'قواعد Firebase',
  'check.SA-BUILD.title': 'سلامة الـbuild',
  'check.SA-PROTECT.title': 'تحصين التطبيق',
  'check.SA-DATA.title': 'بيانات حساسة في الطلبات واللوجات',

  // ------------------------------------------------------------------- secrets
  'SECRET.PRIVATE_KEY.title': 'private key محفوظ جوه المشروع',
  'SECRET.PRIVATE_KEY.why':
      'أي حد عنده صلاحية قراءة على الريبو يقدر ياخد المفتاح، وكمان بيفضل موجود في تاريخ git حتى بعد ما تمسح الملف. أي حاجة متوقعة أو مشفرة بالمفتاح ده بقت مش موثوقة.',
  'SECRET.PRIVATE_KEY.fix':
      'شيل المفتاح من الريبو، واعمله revoke عند الجهة اللي أصدرته، وولّد زوج مفاتيح جديد. سيب الجزء الخاص على السيرفر أو في secret manager، وابعت للموبايل المفتاح العام بس لو محتاج.',

  'SECRET.AWS_ACCESS_KEY.title': 'AWS access key مكتوب في الكود',
  'SECRET.AWS_ACCESS_KEY.why':
      'أي حد يقرا الكود أو يفك الـbinary يقدر يستخدم الـkey ده، وهو كمان موجود في تاريخ git وفي أي fork. مع الـsecret بتاعه يقدر يصرف من حساب AWS بتاعك.',
  'SECRET.AWS_ACCESS_KEY.fix':
      'عطّل المفتاح من IAM، واعمل واحد جديد، وانقل نداءات AWS على الباك-إند. لو التطبيق لازم يكلّم AWS مباشرة، استخدم credentials قصيرة العمر من Cognito Identity Pools، مش مفتاح دائم.',

  'SECRET.GOOGLE_API_KEY.title': 'Google API key مكتوب في الكود',
  'SECRET.GOOGLE_API_KEY.why':
      'مفاتيح Google API مش سرية بطبيعتها، لكن مفتاح غير مقيّد موجود في تطبيق ممكن يُستخدم من أي مكان وتتحاسب إنت عليه.',
  'SECRET.GOOGLE_API_KEY.fix':
      'قيّد المفتاح من Google Cloud Console على package name و SHA-1 بتاع الأندرويد وعلى bundle id بتاع iOS، وعلى الـAPIs اللي التطبيق محتاجها بس. ومفاتيح السيرفر تشيلها من العميل خالص.',

  'SECRET.STRIPE_SECRET.title': 'Stripe secret key مكتوب في الكود',
  'SECRET.STRIPE_SECRET.why':
      'مفتاح Stripe السري (live) يقدر يعمل عمليات دفع ويقرا العملاء ويعمل refunds. وجوده جوه التطبيق معناه إن أي حد يفك الـbinary يقدر يقراه.',
  'SECRET.STRIPE_SECRET.fix':
      'اعمل roll للمفتاح من Stripe dashboard حالًا، وانقل عمليات الدفع على الباك-إند. التطبيق مسموح له بمفتاح publishable بس.',

  'SECRET.GITHUB_TOKEN.title': 'GitHub token مكتوب في الكود',
  'SECRET.GITHUB_TOKEN.why':
      'personal access token موجود في تطبيق أو script بيدّي اللي يلاقيه نفس صلاحياتك: ريبوهات، packages، وأحيانًا secrets الـCI.',
  'SECRET.GITHUB_TOKEN.fix':
      'اعمل revoke للتوكن من GitHub، واعمل واحد جديد fine grained، وسيبه في CI secrets أو secret manager. متقراهوش من جوه التطبيق أبدًا.',

  'SECRET.SLACK_TOKEN.title': 'Slack token مكتوب في الكود',
  'SECRET.SLACK_TOKEN.why':
      'توكن Slack بيخلي أي حد يقرا رسايل الـworkspace ويكتب باسم البوت. التوكنز اللي بتتلقى في تطبيقات الموبايل بتتجمّع بانتظام من APK مفكوك.',
  'SECRET.SLACK_TOKEN.fix':
      'اعمل revoke للتوكن من إعدادات تطبيق Slack، وسيب توكنز البوت على السيرفر بس.',

  'SECRET.JWT.title': 'JSON Web Token مكتوب جوه المشروع',
  'SECRET.JWT.why':
      'التوكن اللي في الكود credential شغّال لأي حد يقراه. لو عمره طويل فهو قد كلمة سر، وغالبًا تابع لحساب حقيقي.',
  'SECRET.JWT.fix':
      'شيل التوكن، وابطّل الـsession على السيرفر، واقرا التوكنز من secure storage وقت التشغيل.',

  'SECRET.FIREBASE_SERVER_KEY.title': 'Firebase server key جوه التطبيق',
  'SECRET.FIREBASE_SERVER_KEY.why':
      'مفتاح Firebase server key يقدر يبعت push لأجهزة المستخدمين ويقرا جزء من بيانات المشروع. مكانه مش في العميل.',
  'SECRET.FIREBASE_SERVER_KEY.fix':
      'امسح الـlegacy server key من Firebase console، واستخدم HTTP v1 بـservice account على الباك-إند، واعمل rotate لأي حاجة اتكشفت.',

  'SECRET.GENERIC_ASSIGNMENT.title': 'قيمة سرية متعيّنة في الكود: {name}',
  'SECRET.GENERIC_ASSIGNMENT.why':
      'القيمة المتعيّنة لـ{name} شكلها credential. لو حقيقية، فهي بتتنزّل مع التطبيق ومش هتقدر تعملها rotate غير بإصدار جديد.',
  'SECRET.GENERIC_ASSIGNMENT.fix':
      'طلّع القيمة من الكود، واقراها من الباك-إند وقت التشغيل، واعملها rotate. ولو هي placeholder، خلّي ده واضح أو امسحها.',

  'SECRET.HIGH_ENTROPY.title': 'نص عشوائي عالي الإنتروبي شكله مفتاح',
  'SECRET.HIGH_ENTROPY.why':
      'نص طويل عشوائي ({length} حرف) غالبًا مفتاح أو توكن. النصوص دي هي أشهر طريقة تتسرّب بيها credentials لتطبيق منشور.',
  'SECRET.HIGH_ENTROPY.fix':
      'اتأكد النص ده إيه. لو credential، انقله على الباك-إند أو secret manager واعمله rotate. ولو بيانات تجربة مالهاش خطورة، ضيفه في allowlist جوه secure_app.yaml.',

  // ------------------------------------------------------------------- storage
  'STORAGE.SHARED_PREFS_TOKEN.title': 'توكن متخزن في SharedPreferences: {key}',
  'STORAGE.SHARED_PREFS_TOKEN.why':
      'SharedPreferences ملف XML غير مشفّر جوه sandbox التطبيق. على جهاز معمول له root أو debuggable، أو من خلال backup، أي حد يقدر يقرا التوكن وينتحل شخصية المستخدم.',
  'STORAGE.SHARED_PREFS_TOKEN.fix':
      'خزّن التوكنز بـflutter_secure_storage اللي بيستخدم Android Keystore و iOS Keychain. وسيب في SharedPreferences flags غير حساسة بس.',

  'STORAGE.USER_DEFAULTS_TOKEN.title': 'توكن متخزن في NSUserDefaults: {key}',
  'STORAGE.USER_DEFAULTS_TOKEN.why':
      'NSUserDefaults ملف plist عادي جوه الـcontainer بتاع التطبيق. بيدخل في النسخ الاحتياطي غير المشفّر ومقروء على جهاز jailbroken، فالتوكن بيتسرّب معاه.',
  'STORAGE.USER_DEFAULTS_TOKEN.fix':
      'خزّن التوكنز في Keychain بـkSecAttrAccessibleAfterFirstUnlockThisDeviceOnly، مثلًا عن طريق flutter_secure_storage أو wrapper صغير native.',

  'STORAGE.ASYNC_STORAGE_TOKEN.title': 'توكن متخزن في AsyncStorage: {key}',
  'STORAGE.ASYNC_STORAGE_TOKEN.why':
      'AsyncStorage بيخزن بياناته في sqlite أو ملف غير مشفّر جوه sandbox التطبيق. على جهاز معمول له root أو debuggable، أو من خلال backup، التوكن يبقى مقروء.',
  'STORAGE.ASYNC_STORAGE_TOKEN.fix':
      'استخدم react-native-keychain أو expo-secure-store أو Keychain و Keystore بتاع النظام للتوكنز. وسيب في AsyncStorage flags غير حساسة بس.',

  // ------------------------------------------------------------------- android
  'ANDROID.ALLOW_BACKUP.title': 'android:allowBackup قيمته {value}',
  'ANDROID.ALLOW_BACKUP.why':
      'لما الـbackup يبقى مفعّل، بيانات التطبيق بما فيها الـpreferences وقواعد البيانات ممكن تتسحب بـadb backup على إصدارات أندرويد القديمة وتترجع على جهاز تاني. ده بينقل التوكنز والبيانات المخزنة بره الموبايل.',
  'ANDROID.ALLOW_BACKUP.fix':
      'حدّد android:allowBackup="false" في الـapplication tag، أو سيب الـbackup وفعّل ملفات android:dataExtractionRules و android:fullBackupContent تستثني مسارات التوكنز والكاش.',

  'ANDROID.CLEARTEXT.title': 'android:usesCleartextTraffic قيمته true',
  'ANDROID.CLEARTEXT.why':
      'الـcleartext معناه HTTP عادي. أي حد على نفس الواي فاي يقدر يقرا الطلبات ويعدّل فيها، بما فيها بيانات الدخول والتوكنز.',
  'ANDROID.CLEARTEXT.fix':
      'شيل الـattribute أو خلّيه false، وخلّي كل حاجة على HTTPS، وضيف network security config لو host داخلي محتاج cleartext بشكل مؤقت.',

  'ANDROID.CLEARTEXT_CONFIG.title':
      'ملف network security config بيسمح بـcleartext',
  'ANDROID.CLEARTEXT_CONFIG.why':
      'أي entry فيها cleartextTrafficPermitted="true" بترجّع HTTP عادي للدومينات دي، وده بيلغي الحماية الافتراضية في النظام.',
  'ANDROID.CLEARTEXT_CONFIG.fix':
      'شيل الـentry، أو حصرها في ملف config للـdebug تحت src/debug/res/xml.',

  'ANDROID.EXPORTED_NO_PERMISSION.title':
      '{component} متصدّر من غير permission: {name}',
  'ANDROID.EXPORTED_NO_PERMISSION.why':
      'الـcomponent المتصدّر أي تطبيق على الجهاز يقدر يشغّله. من غير permission أو تحقق صريح من الـintent، تطبيقات تانية تقدر تدفعله بياناتها أو تقرا اللي بيرجّعه.',
  'ANDROID.EXPORTED_NO_PERMISSION.fix':
      'حدّد android:exported="false" لو مفيش حاجة بره التطبيق محتاجاه. ولو لازم يفضل متصدّر، احميه بـandroid:permission من نوع signature واتحقق من الـcaller ومن الـextras.',

  'ANDROID.INTENT_FILTER_IMPLICIT.title': 'متصدّر بسبب intent filter: {name}',
  'ANDROID.INTENT_FILTER_IMPLICIT.why':
      'أي component عنده intent filter يبقى متاح لتطبيقات تانية، وعلى التطبيقات اللي targetها Android 12 أو أعلى لازم exported يتحدد صراحة. سيبها implicit معناها تخبّي التعرّض.',
  'ANDROID.INTENT_FILTER_IMPLICIT.fix':
      'اكتب android:exported="false" إلا لو تطبيق تاني فعلًا محتاج يوصل للـcomponent ده، وساعتها ضيف permission.',

  'ANDROID.DEBUGGABLE.title': 'android:debuggable قيمته true',
  'ANDROID.DEBUGGABLE.why':
      'التطبيق الـdebuggable بيسمح بتركيب debugger وقراءة الـmemory وتشغيل كود جوه الـprocess. ده طريق مباشر للتوكنز و logic التطبيق.',
  'ANDROID.DEBUGGABLE.fix':
      'شيل android:debuggable من manifest الـrelease. الـdebug builds بتاخده تلقائي؛ متدمجوش في release variant أبدًا.',

  'ANDROID.BACKUP_RULES_MISSING.title': 'الـbackup مفعّل من غير قواعد',
  'ANDROID.BACKUP_RULES_MISSING.why':
      'بما إن allowBackup سايب على القيمة الافتراضية ومفيش ملف قواعد، مجلد بيانات التطبيق كله مؤهل للنسخ الاحتياطي، بما فيه التوكنز والبيانات المخزنة.',
  'ANDROID.BACKUP_RULES_MISSING.fix':
      'ضيف android:dataExtractionRules (لأندرويد 12+) و android:fullBackupContent بقواعد exclude لمسارات التوكنز والكاش وقواعد البيانات، أو اقفل الـbackup خالص.',

  // ----------------------------------------------------------------------- ios
  'IOS.ATS_ARBITRARY_LOADS.title': 'App Transport Security متقفل لكل الطلبات',
  'IOS.ATS_ARBITRARY_LOADS.why':
      'NSAllowsArbitraryLoads بيقفل ATS، فالتطبيق هيكلّم أي host بـHTTP عادي. الترافيك وبيانات الدخول بقت مقروءة على الشبكة.',
  'IOS.ATS_ARBITRARY_LOADS.fix':
      'شيل NSAllowsArbitraryLoads. ولو host معيّن لسه مش شغال TLS، ضيف NSExceptionDomains محدّد مع NSExceptionMinimumTLSVersion.',

  'IOS.ATS_WEB_CONTENT.title': 'ATS متقفل لمحتوى الويب',
  'IOS.ATS_WEB_CONTENT.why':
      'NSAllowsArbitraryLoadsInWebContent بيسمح لـWKWebView يحمّل صفحات HTTP عادية، فالمحتوى والكوكيز بتمشي غير مشفرة.',
  'IOS.ATS_WEB_CONTENT.fix': 'شيل المفتاح وخلّي محتوى الويب على HTTPS.',

  'IOS.ATS_EXCEPTION_DOMAIN.title': 'HTTP غير آمن مسموح لـ{domain}',
  'IOS.ATS_EXCEPTION_DOMAIN.why':
      'استثناء domain فيه NSExceptionAllowsInsecureHTTPLoads بيرجّع HTTP عادي للـhost ده. أي حاجة تتبعت له، بما فيها التوكنز، بتبقى ظاهرة على الشبكة.',
  'IOS.ATS_EXCEPTION_DOMAIN.fix':
      'شيل الاستثناء بعد ما الـhost يدعم TLS. ولو مؤقت، حدّد الـhost بالظبط واكتب صاحبه وتاريخ شيله.',

  'IOS.URL_SCHEME.title': 'Custom URL scheme متسجل: {scheme}',
  'IOS.URL_SCHEME.why':
      'أي تطبيق على الجهاز يقدر يسجل نفس الـscheme ويستقبل لينكاته، فالبيانات اللي بتعدي منه ممكن تتخطف. ده الحالة الكلاسيكية في OAuth callbacks.',
  'IOS.URL_SCHEME.fix':
      'استخدم Universal Links لأي حاجة ليها علاقة بالأمان. ولو الـscheme فضل، اتحقق من كل parameter، ومتعدّيش فيه توكنز، واستخدم PKCE مع https redirect مملوك ليك في OAuth.',

  // -------------------------------------------------------------- dependencies
  'DEPS.VULNERABLE.title': '{vulnId} في {package} {version}',
  'DEPS.VULNERABLE.why':
      'الإصدار ده متسجل في OSV.dev إنه متأثر بـ{vulnId}{aliases}. الثغرات المعروفة أرخص حاجة المهاجم يجربها، لأن الـexploit منشور أصلًا.',
  'DEPS.VULNERABLE.fix':
      'ارفع {package} لـ{fixed} أو أحدث، وشغّل pub get أو flutter pub get تاني، واتأكد إن الـlockfile اتغير فعلًا.',

  'DEPS.STALE.title': '{package} {version} من غير إصدار جديد من {months} شهر',
  'DEPS.STALE.why':
      'آخر إصدار لـ{package} كان في {lastRelease}. المكتبات اللي مالهاش صيانة بتتوقف عن استلام إصلاحات أمنية، وكتير منها بيمنع مكتبات تانية من الترقية.',
  'DEPS.STALE.fix':
      'شوف المكتبة لسه بتتصان ولا لأ، ودوّر على بديل نشط، وخطّط للاستبدال. ولو هتفضل، تابع الـissue tracker بتاعها بنفسك.',

  'DEPS.NO_OSV_ECOSYSTEM.title': '{count} مكتبة {ecosystem} ماتفحصتش للثغرات',
  'DEPS.NO_OSV_ECOSYSTEM.why':
      'OSV.dev ماعندهاش ecosystem اسمها {ecosystem}، فالمكتبات دي ماقدرناش نطابقها مع أي advisory. إننا نعتبرها سليمة يبقى كلام غلط.',
  'DEPS.NO_OSV_ECOSYSTEM.fix':
      'تابع الـadvisories بتاعة المكتبات دي بإيدك، مثلًا من خلال GitHub security alerts على ريبو المصدر، لحد ما OSV تغطي الـecosystem.',

  // ------------------------------------------------------------------ firebase
  'FIREBASE.FIRESTORE_OPEN_READ.title': 'قاعدة Firestore بتسمح بقراءة عامة',
  'FIREBASE.FIRESTORE_OPEN_READ.why':
      'allow read: if true معناها أي حد عنده project id يقدر يقرا الـcollection كلها من غير تسجيل دخول. وproject id سهل تلاقيه جوه التطبيق.',
  'FIREBASE.FIRESTORE_OPEN_READ.fix':
      'اشترط request.auth وحدّد القاعدة على صاحب البيانات، مثلًا allow read: if request.auth.uid == resource.data.ownerId.',

  'FIREBASE.FIRESTORE_OPEN_WRITE.title': 'قاعدة Firestore بتسمح بكتابة عامة',
  'FIREBASE.FIRESTORE_OPEN_WRITE.why':
      'allow write: if true معناها أي حد يقدر يعدّل أو يمسح المستندات في المسار ده. القاعدة دي بتحوّل bug صغير لفقدان بيانات كامل أو سبام.',
  'FIREBASE.FIRESTORE_OPEN_WRITE.fix':
      'اشترط تسجيل الدخول واتحقق من البيانات الجاية جوه القاعدة، وجرّبها على Firebase emulator قبل الـdeploy.',

  'FIREBASE.RTDB_OPEN_READ.title': 'قاعدة Realtime Database بتسمح بقراءة عامة',
  'FIREBASE.RTDB_OPEN_READ.why':
      'قاعدة ".read": true بتفتح الـnode ده لأي حد يعرف رابط قاعدة البيانات، والرابط موجود جوه التطبيق.',
  'FIREBASE.RTDB_OPEN_READ.fix':
      'حدّد ".read": "auth != null" وحدّدها على مسار المستخدم بـauth.uid.',

  'FIREBASE.RTDB_OPEN_WRITE.title': 'قاعدة Realtime Database بتسمح بكتابة عامة',
  'FIREBASE.RTDB_OPEN_WRITE.why':
      'قاعدة ".write": true بتسمح لأي حد يعدّل أو يمسح الـnode ده. القواعد المفتوحة دي من أشهر التسريبات الحقيقية في تطبيقات الموبايل.',
  'FIREBASE.RTDB_OPEN_WRITE.fix':
      'اشترط auth جوه القاعدة، واتحقق من الحقول بـ.validate، واعمل deploy بـfirebase deploy --only database بعد التجربة على الـemulator.',

  // --------------------------------------------------------------------- build
  'BUILD.NO_OBFUSCATION.title':
      'build للـrelease من غير obfuscation: {command}',
  'BUILD.NO_OBFUSCATION.why':
      'من غير --obfuscate و --split-debug-info كود Dart بيتنزّل بأسماء classes و symbols مقروءة، وده بيسهّل الهندسة العكسية وصيد الأسرار جوه الـbinary.',
  'BUILD.NO_OBFUSCATION.fix':
      'ضيف --obfuscate --split-debug-info=build/symbols على أمر build للـrelease، واحتفظ بملفات الـsymbols عشان تقدر تقرا crash reports.',

  'BUILD.DART_DEFINE_SECRET.title': 'سر بيتبعت بـ--dart-define: {name}',
  'BUILD.DART_DEFINE_SECRET.why':
      'أي قيمة بتتبعت بـ--dart-define بتتجمّع جوه الـbinary كثابت. مش سرية: أي حد معاه APK أو IPA يقدر يقراها، وتغييرها محتاج إصدار جديد.',
  'BUILD.DART_DEFINE_SECRET.fix':
      'سيب في --dart-define إعدادات عامة بس. انقل الأسرار الحقيقية على الباك-إند، وابعت للتطبيق توكنز قصيرة العمر وقت التشغيل.',

  'BUILD.MINIFY_DISABLED.title':
      'build الـrelease بيقفل minify أو تقليص الموارد',
  'BUILD.MINIFY_DISABLED.why':
      'مع minifyEnabled false الـrelease بيحتفظ بأسماء classes و methods مقروءة، فالـAPK المفكوك بيبقى قريب من الكود الأصلي.',
  'BUILD.MINIFY_DISABLED.fix':
      'حدّد minifyEnabled true و shrinkResources true في release build type، واحتفظ بملف mapping لفك أسماء الـcrash.',

  // ------------------------------------------------------------ data exposure
  'DATA.SENSITIVE_IN_URL.title':
      '{field} ({class}) في query string أو path في الـURL',
  'DATA.SENSITIVE_IN_URL.why':
      'القيم اللي في الـURL بتتسجل في access logs للسيرفر والـproxy والـanalytics والـcrash reports، وبتفضل في كاش الـCDN. {class} بيتبعت كده بيتسرّب أبعد بكتير من الطلب نفسه.',
  'DATA.SENSITIVE_IN_URL.fix':
      'ابعتها في request body أو Authorization header على HTTPS. ولو API خارجية بتفرض إنها في الـURL، خلّي النداء ده على الباك-إند مش في التطبيق.',

  'DATA.SENSITIVE_LOGGED.title': '{field} ({class}) بيتسجل في اللوج من {call}',
  'DATA.SENSITIVE_LOGGED.why':
      'اللوج اللي بيكتبه {call} بيروح لـlogcat أو console الجهاز، وأدوات تانية وتطبيقات تانية على جهاز معمول له root تقدر تقراه. وكتير من الـrelease builds بتفضل فيها النداءات دي.',
  'DATA.SENSITIVE_LOGGED.fix':
      'شيل اللوج أو سجّل id غير معرّف بس. ولو محتاج تشخيص، حطه تحت kDebugMode أو build flag، ومتسجّلش bodies ولا headers ولا توكنز أبدًا.',

  'DATA.SENSITIVE_ANALYTICS.title':
      '{field} ({class}) بيتبعت للـanalytics أو crash reporting من {call}',
  'DATA.SENSITIVE_ANALYTICS.why':
      'أحداث الـanalytics والـcrash بتخرج من الجهاز وبتتخزن عند طرف تالت، وغالبًا لفترة طويلة. بيانات المستخدم اللي بتتبعت كـevent parameters صعب تمسحها بعدين وسهل تجمعها زيادة.',
  'DATA.SENSITIVE_ANALYTICS.fix':
      'ابعت اسم event عام و id غير معرّف بدل البيانات نفسها. وخلّي حقول الهوية والفلوس بره الـevent parameters والـuser properties والـbreadcrumbs.',

  'DATA.CLEARTEXT_SENSITIVE.title':
      '{field} ({class}) بيتبعت على endpoint بـHTTP عادي: {url}',
  'DATA.CLEARTEXT_SENSITIVE.why':
      'رابط http:// بيبعت الـpath والـquery والـbody مكشوفين، والرد ممكن يتعدّل على شبكة معادية. إرسال {class} هناك بيعرّضه لأي حد على الطريق.',
  'DATA.CLEARTEXT_SENSITIVE.fix':
      'غيّر الـendpoint لـhttps:// واتأكد إن الـhost عنده شهادة صحيحة. ولو الـhost مش قادر على TLS، متبعتلوش بيانات هوية ولا دفع.',

  'DATA.CLEARTEXT_ENDPOINT.title': 'endpoint بـHTTP عادي في الكود: {url}',
  'DATA.CLEARTEXT_ENDPOINT.why':
      'رابط http:// بيبعت الـpath والـquery والـbody مكشوفين. وحتى من غير حقل حساس على نفس السطر، الـHTTP العادي هو أول باب لتخطّف الترافيك.',
  'DATA.CLEARTEXT_ENDPOINT.fix':
      'استخدم https:// في كل الـendpoints، وضيف network security config أو ATS exception للـhost اللي إنت مالكه وبيحتاجها فعلًا بس.',

  'DATA.LOGGING_PAYLOAD.title':
      'محتوى request أو response بيتسجل في اللوج من {call}',
  'DATA.LOGGING_PAYLOAD.why':
      'اللوج في {call} بيكتب headers أو body أو response كامل. ده بينقل توكنز وبيانات مستخدمين لـlogcat أو console الجهاز، وأدوات تانية وتطبيقات تانية على جهاز معمول له root تقدر تقرأها.',
  'DATA.LOGGING_PAYLOAD.fix':
      'سجّل status code و request id بدل المحتوى. ولو محتاج الـbody وقت التشخيص، حطه تحت kDebugMode ومتنزّلوش في الإصدار.',
  'DATA.SENSITIVE_LOCAL_STORAGE.title':
      '{field} ({class}) متخزن غير مشفّر بـ{store}',
  'DATA.SENSITIVE_LOCAL_STORAGE.why':
      '{store} بيكتب في ملف جوه sandbox التطبيق غير مشفّر. على جهاز معمول له root أو debuggable، أو من خلال backup، {class} متخزن هناك يبقى مقروء لحد تاني.',
  'DATA.SENSITIVE_LOCAL_STORAGE.fix':
      'خلّي بيانات الهوية والدفع بره {store}. استخدم flutter_secure_storage (Keychain و Keystore) لأي حاجة لازم تفضل محفوظة، وخزّن أقل قدر محتاجه.',

  'data.class.national_id': 'الرقم القومي',
  'data.class.phone_number': 'رقم الموبايل',
  'data.class.email': 'الإيميل',
  'data.class.user_id': 'معرّف المستخدم',
  'data.class.device_id': 'معرّف الجهاز',
  'data.class.imei': 'IMEI',
  'data.class.card_pan': 'رقم الكارت',
  'data.class.cvv': 'CVV',
  'data.class.iban': 'IBAN',
  'data.class.account_number': 'رقم الحساب',
  'data.class.amount': 'مبلغ التحويل',
  'data.class.transaction_ref': 'مرجع العملية',
  'data.class.wallet_balance': 'رصيد المحفظة',
  'data.class.otp': 'OTP',
  'data.class.pin': 'PIN',
  'data.class.password': 'كلمة السر',
  'data.class.token': 'توكن أو session id',
  'data.class.custom': 'حقل مخصص',

  // ------------------------------------------------------------------ protect
  'PROTECT.NO_PINNING.title': 'لم يُكتشف تثبيت الشهادات',
  'PROTECT.NO_PINNING.why':
      'التطبيق يتعامل مع جلسة أو هوية أو دفع، لكن لم يُعثر على تثبيت شهادات: لا pin-set في إعداد أمان الشبكة، ولا نطاقات مثبَّتة في ATS، ولا حزمة تثبيت، ولا تحقّق ثقة في الكود. التثبيت هو ما يمنع وكيلاً بشهادة جذر موثوقة من قراءة الحركة. الفحص الساكن يرى ملفات المشروع فقط، فالمعنى أنه لم يُكتشف لا أنه غير موجود.',
  'PROTECT.NO_PINNING.fix':
      'ثبّت شهادة الورقة أو الوسيط مع دبوس احتياطي، وضمّن الدبابيس داخل التطبيق، وخطّط للتدوير قبل انتهاء الشهادة.',

  'PROTECT.PINNING_DISABLED.title': 'تثبيت الشهادات مُعدّ لكنه معطَّل فعلياً',
  'PROTECT.PINNING_DISABLED.why':
      'يوجد إعداد تثبيت، وهذا المسار يقبل كل شهادة ({call}). هذا يبدو حماية في المراجعة ولا يتحقق من شيء: أي وكيل يقدّم شهادته فيُقبل. الفحص الساكن يبلّغ عن النمط الذي يراه؛ تأكّد يدوياً.',
  'PROTECT.PINNING_DISABLED.fix':
      'أزل الاستدعاء الذي يقبل كل الشهادات. اترك المصافحة تفشل عند عدم تطابق الدبوس، وسجّل الفشل بدلاً من المتابعة.',

  'PROTECT.NO_BACKUP_PIN.title':
      'مجموعة الدبابيس فيها {count} دبوساً بلا احتياطي',
  'PROTECT.NO_BACKUP_PIN.why':
      'مجموعة بدبوس واحد نقطة فشل واحدة: عند تدوير الشهادة أو تغيّر سلسلة الإصدار تتوقف كل النسخ المثبتة عن الاتصال. لم يُكتشف هنا يعني عدم وجود دبوس ثانٍ.',
  'PROTECT.NO_BACKUP_PIN.fix':
      'أضف دبوساً احتياطياً للشهادة القادمة أو لجهة الإصدار، واختبر التطبيق مع الاثنين قبل التدوير.',

  'PROTECT.PIN_EXPIRED.title': 'انتهت صلاحية مجموعة الدبابيس في {date}',
  'PROTECT.PIN_EXPIRED.why':
      'تحمل المجموعة تاريخ انتهاء {date} وقد مضى. يتوقف أندرويد عن فرض الدبابيس بعد ذلك التاريخ، فالحماية لم تعد فعّالة. الفحص الساكن يقارن التاريخ في الملف بتاريخ اليوم، ولا يتحقق من النسخة المنشورة في المتجر.',
  'PROTECT.PIN_EXPIRED.fix':
      'أصدر نسخة بمجموعة دبابيس جديدة وتاريخ انتهاء جديد قبل انقضاء القديم.',

  'PROTECT.NO_ROOT_DETECTION.title': 'لم يُكتشف كشف الروت أو الجيلبريك',
  'PROTECT.NO_ROOT_DETECTION.why':
      'لم يُعثر على كشف روت أو جيلبريك: لا حزمة كشف، ولا فحص لآثار روت معروفة، ولا فحص مكتوب يدوياً. الجهاز المروّت يقرأ صندوق التطبيق ويعترض كوده. الفحص الساكن يرى ملفات المشروع فقط: لم يُكتشف لا يعني غير موجود.',
  'PROTECT.NO_ROOT_DETECTION.fix':
      'أضف مكتبة كشف، وتفاعل مع النتيجة الإيجابية (امتنع عن البدء أو امسح الجلسة أو قلّل الوظائف)، واعتبر الكشف مطباً لا جداراً.',

  'PROTECT.NO_DEBUGGER_CHECK.title': 'لم يُكتشف فحص اتصال المنقّح',
  'PROTECT.NO_DEBUGGER_CHECK.why':
      'لا شيء يقرأ TracerPid أو isDebuggerConnected أو ما يعادله، فالمنقّح المتصل يقرأ الذاكرة ويتنقل في كود الجلسة. الفحص الساكن يرى ملفات المشروع فقط: لم يُكتشف لا يعني غير موجود.',
  'PROTECT.NO_DEBUGGER_CHECK.fix':
      'افحص وجود منقّح عند البدء وعند العودة للمقدمة، وأوقف المسار الحساس عند وجوده.',

  'PROTECT.NO_INTEGRITY.title': 'لم يُكتشف إثبات سلامة التطبيق',
  'PROTECT.NO_INTEGRITY.why':
      'لم يُعثر على استدعاء Play Integrity أو App Attest، فلا يستطيع الخادم تمييز نسخة أصلية من نسخة معاد تجميعها. الفحص الساكن يرى ملفات المشروع فقط: لم يُكتشف لا يعني غير موجود.',
  'PROTECT.NO_INTEGRITY.fix':
      'اطلب رمز سلامة في الاستدعاءات الحساسة وتحقق منه في الخادم. اعتبر الرمز الفاشل أو الغائب غير موثوق.',

  'PROTECT.NO_SCREENSHOT_PROTECTION.title':
      'لم تُكتشف حماية لقط الشاشة ومبدّل التطبيقات',
  'PROTECT.NO_SCREENSHOT_PROTECTION.why':
      'لا شيء يغطي التطبيق أو يطمسه عند انتقاله للخلفية، ولم يُعثر على معالجة للقط الشاشة. صورة مبدّل التطبيقات تُكتب على القرص ويمكن قراءتها لاحقاً. الفحص الساكن يرى ملفات المشروع فقط: لم يُكتشف لا يعني غير موجود.',
  'PROTECT.NO_SCREENSHOT_PROTECTION.fix':
      'غطِّ النافذة في applicationWillResignActive وأزل الغطاء عند العودة، واعتبر لقط شاشة حساسة إشارة تسريب محتملة.',

  'PROTECT.NO_VPN_DETECTION.title': 'لم يُكتشف فحص VPN',
  'PROTECT.NO_VPN_DETECTION.why':
      'لم يُعثر على فحص VPN: لا شيء يمسح واجهات الشبكة، ولا يسأل النظام هل الاتصال الحالي نفق VPN، ولا يستدعي مكتبة كشف. التطبيق الذي ينقل أموالاً أو هوية يستحق أن يُختبر على شبكة معادية، والوسيط أو الـ VPN أمامه هو طريق قراءة حركته. الفحص الساكن يرى ملفات المشروع فقط: عدم الاكتشاف لا يعني الغياب المؤكد.',
  'PROTECT.NO_VPN_DETECTION.fix':
      'اسأل النظام هل الاتصال الحالي VPN (TRANSPORT_VPN على أندرويد، وCFNetworkCopySystemProxySettings أو NEVPNManager على iOS)، واعتبر وجود VPN أثناء عملية حساسة سبباً لتصعيد التحقق أو الرفض.',

  'PROTECT.NO_CLIPBOARD_PROTECTION.title': 'لم تُكتشف معالجة للحافظة',
  'PROTECT.NO_CLIPBOARD_PROTECTION.why':
      'لم يُعثر على أي تعامل مع الحافظة. القيمة المنسوخة من حقل حساس تبقى مقروءة لتطبيقات أخرى على الجهاز وفي سجل الحافظة. الفحص الساكن يرى ملفات المشروع فقط: لم يُكتشف لا يعني غير موجود.',
  'PROTECT.NO_CLIPBOARD_PROTECTION.fix':
      'علّم القيم المنسوخة كحساسة (EXTRA_IS_SENSITIVE على أندرويد وexpirationDate قصير على iOS) وامسح الحافظة بعد مهلة قصيرة.',

  'skip.noSensitiveFlow':
      'لا توجد جلسة أو هوية أو تدفق دفع، فلا شيء يحتاج تحصيناً',

  // ------------------------------------------------------------------- skipped
  'skip.checkFailed': 'الفحص فشل واتخطّى: {error}',
  'skip.parseFailed': 'تعذّر تحليل {file}: {error}',
  'skip.offline': 'اتخطّى لأن --offline مفعّل',
  'skip.noLockfile': 'مفيش lockfile أو build file مدعوم في المشروع',
  'skip.osvUnreachable': 'تعذّر الوصول لـOSV.dev',
  'skip.checkDisabled': 'متقفل في secure_app.yaml',

  'MUTE.EXPIRED.title': 'الـmute بتاع {rule} انتهى في {until}',
  'MUTE.EXPIRED.why':
      'الـmute اللي ضفته لـ{rule} عدّى تاريخه، فالمشكلة رجعت تظهر في التقرير. ده مقصود، بس معناه إن الإصلاح لسه ما اتعملش.',
  'MUTE.EXPIRED.fix':
      'صلّح المشكلة، أو مدّد الـmute في secure_app.yaml بتاريخ جديد وسبب مكتوب.',

  // ------------------------------------------------------------------------ ui
  'ui.severity.critical': 'حرجة',
  'ui.severity.high': 'عالية',
  'ui.severity.medium': 'متوسطة',
  'ui.severity.low': 'منخفضة',
  'ui.severity.info': 'معلومات',
  'ui.table.severity': 'الخطورة',
  'ui.table.check': 'الفحص',
  'ui.table.masvs': 'MASVS',
  'ui.table.location': 'المكان',
  'ui.table.message': 'المشكلة',
  'ui.summary.title': 'الملخص',
  'ui.summary.total': 'عدد المشاكل',
  'ui.summary.muted': 'متكتّمة',
  'ui.summary.skipped': 'فحوصات اتخطّت',
  'ui.summary.checksRun': 'فحوصات اشتغلت',
  'ui.summary.failOn': 'يفشل عند',
  'ui.summary.result': 'النتيجة',
  'ui.summary.passed': 'ناجح',
  'ui.summary.failed': 'فاشل',
  'ui.summary.clean': 'مفيش مشاكل. مفيش حاجة عند الحد اللي انت محدده أو أعلى.',
  'ui.report.title': 'تقرير Secure App الأمني',
  'ui.report.subtitle': 'تحليل ساكن لمشروع موبايل، مربوط بـOWASP MASVS',
  'ui.report.generated': 'اتولّد في',
  'ui.report.root': 'المشروع',
  'ui.report.language': 'اللغة',
  'ui.report.findings': 'المشاكل',
  'ui.report.noFindings': 'مفيش مشاكل عند الحد المحدد أو أعلى.',
  'ui.report.protection': 'تحصين التطبيق (SA-PROTECT)',
  'ui.protect.detected': 'مكتشَف',
  'ui.protect.notDetected': 'غير مكتشَف',
  'check.SA-PIN.title': 'فحص تثبيت الشهادة',
  'PROTECT.AREA.pinning.live': 'التثبيت المباشر',

  'PIN.NOT_CHECKED.title': 'لم يُمكن فحص البصمات مقابل الخادم الحالي',
  'PIN.NOT_CHECKED.why':
      'التثبيت مستخدم هنا، لكن قيمة البصمة ليست نصاً ثابتاً يستطيع الفحص قراءته: تأتي من إعدادات وقت التشغيل أو من خادم إعدادات أو من مخزن أسرار. التخمين أسوأ من الإفصاح، لذا يُبلَّغ عنها كغير مفحوصة لا كسليمة.',
  'PIN.NOT_CHECKED.fix':
      'مرّر البصمة التي يستخدمها البناء فعلاً عبر --pin host=PIN[,PIN] (بصمة SHA-256 للمفتاح العام أو للشهادة كاملة، base64 أو hex)، أو انقل القيمة إلى ملف إعدادات ثابت يستطيع الفحص قراءته.',

  'PIN.MISMATCH.title': 'الشهادة المثبَّتة لا تطابق الخادم الحالي',
  'PIN.MISMATCH.why':
      'فتح الفحص اتصال TLS بالخادم المثبَّت وقارن كل بصمة مضبوطة ببصمة SHA-256 لمفتاح كل شهادة العامة (SPKI). لم تتطابق أي بصمة. كل مستخدمي هذا الإصدار سيصطدمون بخطأ اتصال مع هذا الخادم. السبب المعتاد بصمة قديمة: تغيّرت الشهادة ولم تتغيّر البصمة. والبصمة المكتوبة لشهادة وسيطة تتعارض أيضاً حين يبدأ الخادم بإرسال سلسلة مختلفة.',
  'PIN.MISMATCH.fix':
      'أعد حساب البصمات من السلسلة الحالية (SHA-256 للمفتاح العام SPKI لا للشهادة كاملة)، وأضف بصمة احتياطية للمفتاح التالي، واضبط تاريخ انتهاء على مجموعة البصمات حتى تفشل البصمة القديمة مفتوحة لا مغلقة.',

  'PROTECT.AREA.pinning': 'التثبيت',
  'PROTECT.AREA.root': 'الروت',
  'PROTECT.AREA.debugger': 'المنقّح',
  'PROTECT.AREA.integrity': 'السلامة',
  'PROTECT.AREA.screen': 'الشاشة',
  'PROTECT.AREA.clipboard': 'الحافظة',
  'PROTECT.AREA.vpn': 'VPN',
  'ui.report.notesTitle': 'ملاحظات (ليست مشاكل)',
  'ui.summary.notes': 'ملاحظات',
  'ui.report.mutedTitle': 'مشاكل متكتّمة',
  'ui.report.skippedTitle': 'فحوصات اتخطّت',
  'ui.report.why': 'ليه دي مهمة',
  'ui.report.fix': 'إزاي تتصلح',
  'ui.report.evidence': 'الدليل',
  'ui.report.location': 'المكان',
  'ui.report.reference': 'مرجع',
  'ui.report.masvs': 'MASVS',
  'ui.report.check': 'الفحص',
  'ui.report.rule': 'القاعدة',
  'ui.report.footer':
      'اتولّد بـsecure_app، وهو فاحص ساكن. مش بديل عن penetration test ومش بيراقب الترافيك الحقيقي.',
  'ui.report.until': 'متكتّم لحد',
  'ui.report.reason': 'السبب',
  'ui.report.checksList': 'الفحوصات اللي اشتغلت',
  'ui.cli.starting': 'بيفحص',
  'ui.cli.wrote': 'اتكتب',
  'ui.cli.configCreated': 'ملف الإعدادات اتكتب',
  'ui.cli.configExists':
      'ملف الإعدادات موجود بالفعل، استخدم --force للكتابة فوقه',
  'ui.cli.usage': 'طريقة الاستخدام',
  'ui.cli.unknownCommand': 'أمر غير معروف',
  'ui.cli.noChecks': 'مفيش فحوصات مختارة',
  'ui.cli.helpHint': 'شغّل secure_app --help للاستخدام.',
  'ui.cli.error': 'خطأ',
  'ui.cli.offline': 'وضع offline: مفيش أي اتصال بالشبكة (OSV و pub.dev و npm).',
  'ui.cli.langHint': 'لغة التقرير',
  'ui.cli.failOnHint': 'أقل خطورة تخلي الأمر يرجّع 1 (none يقفلها)',
  'ui.cli.formatHint': 'صيغة الخروج',
  'ui.cli.outputHint': 'اكتب التقرير في المسار ده (مجلد لو --format all)',
  'ui.cli.configHint': 'ملف الإعدادات (افتراضي: secure_app.yaml في المشروع)',
  'ui.cli.offlineHint': 'تخطّي كل الاتصالات بالشبكة',
  'ui.cli.noColorHint': 'إيقاف ألوان التيرمنال',
  'ui.cli.pathHint': 'مجلد المشروع (افتراضي: المجلد الحالي)',
  'ui.cli.commandScan': 'افحص مشروع واطلع تقرير بالمشاكل',
  'ui.cli.commandFix': 'طبّق الإصلاحات الآمنة واطبع إرشادات لما تبقّى',
  'ui.cli.commandRuntime': 'قُد جهازاً عبر فحوص وقت التشغيل (أندرويد)',
  'ui.cli.commandInit': 'اكتب ملف secure_app.yaml بالإعدادات الافتراضية',
  'ui.cli.commandChecks': 'اعرض الفحوصات وقواعدها وربطها بـMASVS',
  'ui.checks.title': 'الفحوصات',
  'ui.checks.rules': 'القواعد',
  'ui.checks.none': 'مفيش',
  'project.type.flutter': 'Flutter',
  'project.type.reactNative': 'React Native',
  'project.type.unknown': 'غير معروف',
  'skip.unsupportedType': 'مش منطبق على مشروع {type}',
  'ui.report.projectType': 'نوع المشروع',
  'ui.cli.projectType': 'نوع المشروع المكتشف',
  'ui.cli.typeHint':
      'حدّد نوع المشروع (flutter أو react-native أو kmp أو android أو ios)',
  'ui.cli.typeUnknown': 'معرفناش نوع المشروع؛ استخدم --type لتحديده',

  // ------------------------------------------------------------------ runtime
  'ui.rt.environment': 'البيئة',
  'ui.rt.environmentNote':
      'حقائق عن الجهاز لا أحكام على التطبيق: لا شيء هنا يُحسب كمشكلة.',
  'ui.rt.title': 'فحص وقت التشغيل لـ',
  'ui.rt.device': 'الجهاز',
  'ui.rt.emulator': 'محاكي',
  'ui.rt.physical': 'جهاز حقيقي',
  'ui.rt.apk': 'ملف APK',
  'ui.rt.component': 'مكوّن التشغيل',
  'ui.rt.preflightFailed': 'فشل الفحص المسبق، ولم يُنفَّذ شيء',
  'ui.rt.dryRun': 'تجربة فقط: لم يُلمس أي جهاز ولم يُنفَّذ أي أمر.',
  'ui.rt.dryRunNote':
      'خطة الأوامر أدناه هي ما سيصدره التشغيل الحقيقي، بالترتيب.',
  'ui.rt.checkOnly': 'الفحص المسبق سليم. لم يُنفَّذ شيء لأن --check مُمرَّر.',
  'ui.rt.evidence': 'الدليل',
  'ui.rt.plan': 'خطة الأوامر',
  'ui.rt.summary': 'الأحكام',
  'ui.rt.heldBack': 'حماية لم تصمد',
  'ui.rt.noFinding': 'كل الحمايات صمدت أو تعذّر الحكم عليها',
  'ui.rt.honesty':
      'حكم "لا تفاعل" ليس دليلاً على غياب الحماية: قد لا يكون التطبيق قد وصل إلى الشاشة الحساسة.',

  'rt.check.root-reaction': 'التفاعل مع الروت',
  'rt.check.debugger-reaction': 'التفاعل مع المنقّح',
  'rt.check.signature-change': 'تغيير التوقيع',
  'rt.check.screenshot-protection': 'حماية لقط الشاشة',
  'rt.check.proxy-pinning': 'التثبيت خلف وكيل',
  'rt.check.frida-reaction': 'التفاعل مع Frida',

  'rt.verdict.reacted': 'تفاعل',
  'rt.verdict.no-reaction': 'لا تفاعل',
  'rt.verdict.inconclusive': 'غير حاسم',
  'rt.verdict.skipped': 'متجاوز',

  'rt.note.detectionLogged': 'سجّل التطبيق إشارة كشف ولم تصمد العملية بعدها.',
  'rt.note.crashed':
      'انهار التطبيق بعد الإجراء. الانهيار تفاعل، لكنه تفاعل فظ.',
  'rt.note.exited':
      'خرج التطبيق دون تسجيل كشف. لم يبقَ قائماً، وهذا تفاعل، لكن التقرير لن يدّعي أنه كشف شيئاً.',
  'rt.note.noReaction':
      'بقي التطبيق يعمل دون إشارة كشف. هذا ليس دليلاً على غياب الحماية: قد لا يكون قد وصل إلى الشاشة الحساسة التي تتحقق من {action}.',
  'rt.note.launchFailed': 'تعذّر تشغيل التطبيق، فلم يُختبر شيء.',
  'rt.note.rootPhysical':
      'التفاعل مع الروت يحتاج جهازاً مروّتاً، وهذه الأداة لا تروّت هاتفاً حقيقياً أبداً. استخدم صورة محاكي قابلة للروت.',
  'rt.note.notRooted':
      'الجهاز غير مروّت: رُفض adb root ولم يوجد ملف su. روّت المحاكي أو استخدم صورة Google APIs بصلاحية الروت.',
  'rt.note.notRunning': 'التطبيق لا يعمل بعد التشغيل، فتعذّر إرفاق المنقّح.',
  'rt.note.notDebuggable':
      'لا توجد عملية قابلة للتنقيح في adb jdwp، فالمنقّح لا يستطيع الإرفاق. نسخة الإصدار غير قابلة للتنقيح، وهذا يجعل الحكم غير حاسم لا ناجحاً.',
  'rt.note.jdwpForwardFailed':
      'فشل تمرير منفذ JDWP، فلم يُرفق المنقّح إطلاقاً.',
  'rt.note.noApk': 'لا يوجد ملف APK لإعادة توقيعه.',
  'rt.note.keytoolMissing':
      'لم يعمل keytool. يأتي مع JDK المرفق مع Android Studio.',
  'rt.note.apksignerMissing':
      'لم يعمل apksigner. ثبّت build-tools من Android SDK وأضفه إلى PATH.',
  'rt.note.installFailed':
      'تعذّر تثبيت APK المعاد توقيعه، فلم يُشغَّل التطبيق أبداً.',
  'rt.note.screencapFailed':
      'لم يُرجع screencap شيئاً قابلاً للاستخدام، فتعذّر الحكم على الإطار.',
  'rt.note.imageUnreadable':
      'اللقطة ليست PNG يمكن لهذه الأداة قراءتها، فلن تخمّن إن كان الإطار قد فُرّغ.',
  'rt.note.frameBlanked':
      'الإطار فارغ: التطبيق على الأرجح يمسك FLAG_SECURE أو ما يعادله.',
  'rt.note.frameCaptured':
      'التُقط الإطار وفيه محتوى ({percent}% من البكسلات المفحوصة مضيئة)، فلا شيء يفرّغ الشاشة.',
  'rt.note.optIn': 'لم يُطلب: مرّر {flag} لتشغيله.',
  'rt.note.physicalRefused':
      'مرفوض: هذا الفحص يعيد توقيع التطبيق وتثبيته، والجهاز ليس محاكياً. مرّر --allow-device إن كنت تعني ذلك فعلاً.',
  'rt.note.fridaPhysical':
      'مرفوض: Frida يحتاج جهازاً مروّتاً، وهذا ليس محاكياً. مرّر --allow-device إن كنت تعني ذلك فعلاً.',
  'rt.note.fridaDownloadFailed': 'لم ينجح تنزيل frida-server: {reason}',
  'rt.note.fridaMissing':
      'لم يُعثر على ملف frida-server. مرّر --frida-server <path>، أو ضع frida-server على PATH، أو أضف --download لتنزيل نسخة {abi} من github.com/frida/frida/releases إلى {cache} (تُخزَّن وتُعاد بعد ذلك). لا يُنزَّل شيء بدون --download.',
  'rt.note.fridaPushFailed':
      'لم يُمكن دفع frida-server إلى الجهاز، فلم يُربط أي جلسة.',
  'rt.note.fridaNotListening':
      'بدأ frida-server لكنه لم يستمع على منفذه، فلم يُمكن ربط جلسة.',
  'rt.note.fridaNoSession':
      'ظل التطبيق يعمل، لكن لم تُربط جلسة frida (أداة frida غير مثبّتة)، فهذا لا يقول شيئاً عن ملاحظته للأدوات.',
  'rt.note.fridaError':
      'رفع فحص frida خطأ. تم تنظيف كل ما شغّله، والنتيجة غير حاسمة.',
  'rt.note.proxyStartFailed': 'لم يبدأ mitmdump، فلم يُمكن اعتراض أي حركة.',
  'rt.note.proxyAccepted':
      'فكّ الوسيط تشفير {count} طلباً من التطبيق إلى {hosts}. التطبيق قبل الشهادة المحقونة، أي أن التثبيت غير مطبّق على تلك الطلبات.',
  'rt.note.proxyNoTraffic':
      'لم يُرسل التطبيق أي طلب رآه الوسيط خلال {seconds} ثانية، فهذا لا يثبت شيئاً في أي اتجاه.',
  'rt.note.proxyError':
      'رفع فحص الوسيط خطأ. أُزيل كل ما ثبّته، والنتيجة غير حاسمة.',
  'rt.note.noMitmproxy':
      'mitmproxy غير موجود في PATH، فإجابة التثبيت تبقى ساكنة فقط. ثبّت mitmproxy وشغّل مع --proxy-pinning لاختباره في وقت التشغيل.',
  'rt.note.proxyNotSet': 'تعذّر ضبط وكيل الجهاز، فلم تُعترض أي حركة.',
  'rt.note.tlsRejected':
      'رفض التطبيق الاتصال المعترض، وهذا هو شكل التثبيت في وقت التشغيل.',

  // ---------------------------------------------------------------------- fix
  'ui.fix.title': 'خطة الإصلاح لـ',
  'ui.fix.modeDryRun':
      'الوضع: تجربة فقط. لا يُكتب أي شيء. استخدم --apply للكتابة.',
  'ui.fix.modeApply': 'الوضع: تنفيذ. تُكتب التعديلات الآمنة على القرص.',
  'ui.fix.safetyClean':
      'السلامة: شجرة عمل git نظيفة ({root})، فكل تعديل يمكن مراجعته بـ git diff.',
  'ui.fix.safetyNotRepo':
      'السلامة: المشروع ليس مستودع git، فتعذّر فحص التغييرات غير المحفوظة. الكتابة تبقى ذرّية.',
  'ui.fix.safetyNoGit':
      'السلامة: أداة git غير متاحة هنا، فتعذّر فحص التغييرات غير المحفوظة. الكتابة تبقى ذرّية.',
  'ui.fix.safetyDirty':
      'توقف التنفيذ: شجرة عمل git فيها {count} مساراً متغيراً: {paths}',
  'ui.fix.safetyDirtySummary':
      'السلامة: شجرة عمل git فيها {count} مساراً متغيراً: {paths}. يستمر التنفيذ لأن --force مُمرَّر.',
  'ui.fix.safetyDirtyHint':
      'احفظ التغييرات أو خزّنها مؤقتاً، أو استخدم --force إن أردت فعلاً خلطها بإصلاحات الأداة.',
  'ui.fix.sectionAuto': 'مُصلَح تلقائياً',
  'ui.fix.sectionAutoNote':
      'حتمي وقليل المخاطر. يُكتب ذرّياً، وفقط في الملفات التي تُحلَّل بنجاح.',
  'ui.fix.sectionPatch': 'رقعة جاهزة، لم تُطبَّق',
  'ui.fix.sectionPatchNote':
      'التعديل الدقيق معروض أدناه، لكن تطبيقه قرار: قد يكسر نقطة نهاية حقيقية أو بناءً.',
  'ui.fix.sectionManual': 'يدوي، لم يُلمس',
  'ui.fix.sectionManualNote':
      'لا يُغيَّر أي ملف. كل سطر يوضح سبب حاجته إلى تدخل بشري.',
  'ui.fix.sectionRotate': 'أبطِل المفتاح الآن',
  'ui.fix.rotateNote':
      'تجاهل ملف اعتماد لا يلغي التسريب: الاعتماد موجود بالفعل في تاريخ git وفي كل نسخة.',
  'ui.fix.rotateLine':
      'أبطِله عند المزوّد، أصدر بديلاً، وامحُه من التاريخ إن كان المستودع قد شاركه أحد',
  'ui.fix.sectionSkipped': 'ملفات تُركت كما هي',
  'ui.fix.sectionDiff': 'الفروق',
  'ui.fix.sectionDiffNote': 'هذه التعديلات يكتبها --apply.',
  'ui.fix.sectionPatchDiff': 'رقعة لم تُطبَّق',
  'ui.fix.sectionPatchDiffNote':
      'معروضة كرقعة فقط. لم يُكتب منها شيء، ولن يكتبها --apply.',
  'ui.fix.autoCount': 'مُصلَح تلقائياً',
  'ui.fix.patchCount': 'رقعة جاهزة',
  'ui.fix.manualCount': 'يدوي',
  'ui.fix.filesChanged': 'ملفات متغيرة',
  'ui.fix.wrote': 'كُتب',
  'ui.fix.nothing': 'لا شيء',
  'ui.fix.dryRunNote':
      'تجربة فقط: لم يُكتب شيء. أعد الأمر نفسه مع --apply لكتابة هذه التعديلات.',
  'ui.fix.nothingToFix': 'لا شيء لإصلاحه: الفحص لم يجد نتائج في هذا التحديد.',
  'ui.fix.onlyRule': 'قاعدة واحدة',
  'ui.fix.onlyCategory': 'فحص واحد',
  'ui.fix.cleanSecondRun':
      'لا شيء لفعله: إصلاحات التشغيل السابق مطبَّقة بالفعل.',
  'ui.fix.usage':
      'الاستخدام: secure_app fix [path] [--dry-run | --apply] [--only RULE] [--category CHECK] [--force]',

  'fix.edit.allowBackupOff': 'android:allowBackup من "true" إلى "false"',
  'fix.edit.allowBackupAdded':
      'إضافة android:allowBackup="false" إلى وسم application',
  'fix.edit.cleartextOff': 'android:usesCleartextTraffic من "true" إلى "false"',
  'fix.edit.debuggableRemoved': 'حذف android:debuggable',
  'fix.edit.cleartextBaseConfig':
      'cleartextTrafficPermitted من "true" إلى "false" في الإعداد الأساسي',
  'fix.edit.gradleReleaseOn': 'تشغيل minify و shrink في نوع بناء الإصدار',
  'fix.edit.obfuscateFlags':
      'إضافة --obfuscate --split-debug-info=build/symbols إلى أمر بناء الإصدار',
  'fix.edit.gitignoreCredential': 'إضافة {file} إلى .gitignore',
  'fix.edit.dependencyBump': '{package} من {from} إلى {to}',
  'fix.edit.cleartextEndpoint': '{from} إلى {to}',

  'fix.reason.secret':
      'أبطِل السر وانقله إلى إعدادات أولاً: تعديله في مكانه يكسر التطبيق ويخفي التسريب',
  'fix.reason.dependency': 'ترقية حزمة قرار يحمل خطر كسر',
  'fix.reason.dependencyUnchecked':
      'هذا النظام البيئي غير مغطّى في OSV.dev، فتحذيراته تُتابَع يدوياً',
  'fix.reason.firebase': 'القاعدة الصحيحة تعتمد على نموذج بياناتك',
  'fix.reason.ios':
      'تغيير ATS ومخططات الروابط قد يكسر حركة حقيقية وروابط عميقة',
  'fix.reason.data': 'يحتاج قراراً في السلوك: ما يُسجَّل ويُرسَل ويُخزَّن',
  'fix.reason.storage': 'نقل رمز إلى تخزين آمن يغيّر كود التطبيق',
  'fix.reason.androidBehaviour':
      'يحتاج قراراً في من يحق له استدعاء هذا المكوّن',
  'fix.reason.exportedComponent':
      'تصدير مكوّن قرار في من يمكنه الوصول إليه، وتغييره يغيّر سلوك التطبيق',
  'fix.reason.dartDefine':
      'القيمة تُجمَّع داخل الملف التنفيذي وليست سرية: انقلها إلى الخادم، أبطِلها، ومرّر إعدادات عامة فقط',
  'fix.reason.buildScript': 'أمر البناء ليس في موضع تستطيع الأداة تعديله بأمان',
  'fix.reason.protection':
      'التحصين يحتاج كوداً: الفحص الساكن يبلّغ فقط عما لا يراه',
  'fix.reason.unknown': 'لا يوجد إصلاح تلقائي معرَّف لهذه القاعدة',
  'fix.reason.unparsable': 'تعذّر تحليل الملف فتُرك كما هو: {error}',
  'fix.reason.editInvalid':
      'التعديل ينتج ملفاً غير صالح للتحليل، فتُرك الملف كما هو: {error}',
  'fix.reason.noApplicationTag': 'لم يوجد وسم application، فتُرك الملف كما هو',
  'fix.reason.editDidNotApply':
      'التعديل لم ينطبق على ما هو موجود على القرص؛ اضبط {attribute} يدوياً',
  'fix.reason.cleartextNamedDomain':
      'السماح بالنص الصريح لنطاقات محددة لا لكل النطاقات، وإيقافه قد يكسر مضيفاً يعمل بـ http فقط',
  'fix.reason.noReleaseBlock': 'الإعداد ليس داخل نوع بناء الإصدار',
  'fix.reason.noBuildCommand':
      'لا يوجد أمر flutter build في ذلك السطر؛ أضف --obfuscate --split-debug-info=build/symbols إلى: {command}',
  'fix.reason.credentialAlreadyIgnored':
      '{file} متجاهَل بالفعل، لكن الاعتماد نفسه ما زال بحاجة إلى إبطال',
  'fix.reason.dependencyPatch': 'رقعة جاهزة: {package} إلى {version} في {file}',
  'fix.reason.dependencyNoFixedVersion':
      'لا يوجد إصدار مُصلَح منشور لـ {package}',
  'fix.reason.dependencyNoPin':
      '{package} غير مثبَّتة على إصدار محدد، فلا يوجد سطر واحد لترقيعه',
  'fix.reason.cleartextPatch': 'رقعة جاهزة: {url}',
  'fix.note.nothingToFix': 'الفحص لم يجد نتائج',
  // Dependency scan (secure_app deps).
  'deps.header': '{vulns} مشاكل في {packages} باكدج',
  'deps.label.problem': 'المشكلة',
  'deps.label.impact': 'يعني إيه',
  'deps.label.severity': 'الخطورة',
  'deps.label.fix': 'الحل',
  'deps.label.reference': 'المرجع',
  'deps.clean.line': 'مفيش عليها حاجة',
  'deps.unreachable.all': 'مقدرتش أوصل OSV، فالنتيجة دي مش حكم على الباكدجات.',
  'deps.unreachable.line': 'مقدرتش أسأل OSV عنها، فهي مش محسوبة سليمة',
  'deps.severity.withScore': '{band} {score}',
  'deps.severity.bandOnly': '{band} (مفيش سكور CVSS منشور)',
  'deps.fix.upgrade': 'رقّي {package} لـ{version}',
  'deps.fix.none': 'مفيش نسخة محددة بتصلّحها، شوف الإشعار',
  'deps.verdict.none': 'مفيش أي ثغرة معروفة في {packages} باكدج.',
  'deps.verdict.critical': '{count} ثغرات خطيرة، متطلعش النسخة دي.',
  'deps.verdict.high': '{count} ثغرات عالية، بتتصلح قبل الـrelease.',
  'deps.verdict.medium':
      'مفيش حاجة عالية، فيه {count} ثغرات متوسطة تصلحها لما تقدر.',
  'deps.verdict.unknown': 'مقدرتش أتحقق، فخدها على إنها مجهولة مش سليمة.',
  'deps.report.heading': 'تقرير الاعتماديات',
  'deps.report.project': 'المشروع',
  'deps.report.generated': 'اتعمل في',
  'deps.report.lockfile': 'ملف الاعتماديات',
  'deps.report.packages': 'باكدج',
  'deps.report.vulnerablePackages': 'فيها ثغرات',
  'deps.report.high': 'عالية أو خطيرة',
  'deps.report.unreachable': 'مقدرتش أتحقق منها',
  'deps.report.findings': 'الثغرات',
  'deps.report.clean': 'مفيش ثغرات معروفة في الباكدجات اللي عندك.',
  'deps.report.cleanPackages': 'باكدجات سليمة',
  'deps.report.footer':
      'اتعمل بـsecure_app من بيانات OSV.dev. الثغرات المعروفة بس، وعدم وجود finding مش دليل إن الباكدج سليمة.',
  'deps.cli.dryrun': 'هيتغيّر كده (dry run، مش اتطبّق):',
  'deps.cli.applied': 'اتغيّر واتحفظ، والتِستات عدّت.',
  'deps.cli.reverted.tests': 'التِستات فشلت، فرجّعت كل حاجة زي ما كانت:',
  'deps.cli.reverted.resolve':
      'مقدرتش أحل الاعتماديات الجديدة، فرجّعت كل حاجة زي ما كانت:',
  'deps.cli.transitive':
      'مش موجود في pubspec.yaml، فهو تابع لباكدج تانية - رقّي اللي بيجيبه.',
  'deps.cli.major': 'دي ترقية major، ممكن تكسر API.',
  'deps.cli.written': 'التقارير اتكتبت:',
  'deps.cli.nofix': 'مفيش حاجة تصلحها.',
  'deps.class.injection.problem':
      '{package} {version} بيسمح لقيمة جاية من برّه إنها تدخل جوه الطلب اللي بيبنيه، فلو القيمة فيها سطر جديد أو علامة فاصلة بتتفسّر كإنها جزء من الطلب نفسه.',
  'deps.class.injection.impact':
      'اللي يقدر يتحكم في القيمة دي يقدر يضيف هيدرز من عنده أو يقسم الطلب، وده الطريق المعروف لسرقة التوكن أو الباسورد.',
  'deps.class.xss.problem':
      '{package} {version} بيحط قيمة في الصفحة من غير ما يعزلها، فالمتصفح بيعتبرها كود مش نص.',
  'deps.class.xss.impact':
      'أي سكربت حد يزرعه في القيمة دي هيشتغل جوه صفحتك بنفس صلاحيات المستخدم اللي فاتحها.',
  'deps.class.exposure.problem':
      '{package} {version} بيرجّع أو بيسجّل بيانات المفروض تفضل مستخبية، واللي بيستخدمه مش عارف.',
  'deps.class.exposure.impact':
      'اللي ورا البيانات دي، توكن أو بيانات مستخدم تاني أو مسار ملف، بيطلع مكان حد يقدر يقراه.',
  'deps.class.tls.problem':
      '{package} {version} بيقبل اتصال TLS من غير ما يتأكد صح من الشهادة اللي بتثبت إن السيرفر هو اللي بيدّعي إنه هو.',
  'deps.class.tls.impact':
      'أي حد يقدر يقعد في النص بين التطبيق والسيرفر يقدر يحط شهادته ويقرا أو يعدّل كل حاجة، الباسوردات كمان.',
  'deps.class.path.problem':
      '{package} {version} بيبني مسار ملف من قيمة مش بيتأكد منها، فـ.. جواها بيطلّع بره الفولدر المفروض.',
  'deps.class.path.impact':
      'ملف بره الفولدر ده بيتقرا أو يتكتب: إعدادات أو مفتاح أو بيانات تطبيق تاني.',
  'deps.class.auth.problem':
      '{package} {version} ممكن يتخلي يتخطى التأكد من هوية اللي بيطلب.',
  'deps.class.auth.impact':
      'طلب كان المفروض يترفض بيعدي، فمستخدم يقدر يتصرف مكان واحد تاني أو من غير أي هوية.',
  'deps.class.authz.problem':
      '{package} {version} بيخلي اللي بيطلب يوصل لحاجة مش مسموح له بيها.',
  'deps.class.authz.impact':
      'بيانات مستخدم تاني أو عملية إدارية بقت متاحة لأي حد يعرف يطلبها صح.',
  'deps.class.dos.problem':
      '{package} {version} ممكن يتخلي ياخد وقت ومجهود أضعاف اللي المدخل يستاهل.',
  'deps.class.dos.impact':
      'طلب واحد متعمول بيخلي التطبيق مشغول، وبطّل يرد على الناس التانية.',
  'deps.class.deserialization.problem':
      '{package} {version} بيحوّل داتا جاية من برّه لكائنات من غير ما يتأكد إنها إيه.',
  'deps.class.deserialization.impact':
      'اللي يتحكم في الداتا دي بيختار الكائنات اللي بتتبني، وده ممكن يوصل لتنفيذ كود.',
  'deps.class.credentials.problem':
      '{package} {version} بيشحن أو بيكشف مفتاح أو باسورد في مكان أي حد يقدر يقراه.',
  'deps.class.credentials.impact':
      'المفتاح موجود في التطبيق نفسه أو في الكود، فهو مش سر خلاص: أي حد معاه التطبيق معاه المفتاح.',
  'deps.class.ssrf.problem':
      '{package} {version} بيجيب رابط اللي بيطلب هو اللي مختاره.',
  'deps.class.ssrf.impact':
      'المهاجم بيوجّهه لعنوان جوه الشبكة ويستخدم تطبيقك عشان يوصل لحاجة مخفية.',
  'deps.class.prototype.problem':
      '{package} {version} بيدمج مفاتيح جاية من برّه في كائن من غير ما يمنع المفاتيح الخاصة.',
  'deps.class.prototype.impact':
      'المهاجم بيغيّر سلوك كل الكائنات في البرنامج، مش بياناته بس.',
  'deps.class.redirect.problem':
      '{package} {version} بيتبع تحويل لعنوان مش بيتأكد منه.',
  'deps.class.redirect.impact':
      'المستخدم بيوصل لموقع المهاجم مختاره، وأي توكن في الرابط بيروح معاه.',
  'deps.class.xxe.problem':
      '{package} {version} بيقرا XML وهو سايب الـexternal entities مفتوحة.',
  'deps.class.xxe.impact':
      'مستند متعمول بيخلي القارئ يقرا ملف من الجهاز أو ينادي عنوان جوه الشبكة.',
  'deps.class.memory.problem':
      '{package} {version} ممكن يقرا أو يكتب بره المساحة اللي كان المفروض يستخدمها.',
  'deps.class.memory.impact':
      'أحسن حالة إن التطبيق يقفل، وأوحش حالة إن المهاجم يتحكم في اللي بيتنفذ بعده.',
  'deps.class.validation.problem':
      '{package} {version} بيثق في مدخلات كان المفروض يتأكد منها.',
  'deps.class.validation.impact':
      'أي حاجة التحقق كان بيمنعها، صيغة غلط أو قيمة كبيرة أو نوع غلط، بتعدي.',
  'deps.class.other.problem': '{package} {version} عليه ثغرة منشورة: {summary}',
  'deps.class.other.impact':
      'الإشعار بيوصف الحالة اللي بتوصل للثغرة؛ اقراه قبل ما تقرر إن دي تستنى.',
  'deps.cli.nolock': 'مفيش pubspec.lock هنا، يعني مفيش نسخ متحلّة أفحصها.',
  'ui.cli.commandDeps': 'ثغرات الباكدجات من OSV، مشروحة، ومعاها الحل',
  'deps.report.subtitle':
      'الثغرات اللي OSV عارفها في الباكدجات اللي المشروع مثبّتها. متحسوبة لوحدها، مش مضافة على الـfindings اللي فوق.',
  'deps.header.zero': 'مفيش مشاكل',
  'deps.header.one': 'مشكلة واحدة في باكدج واحد',
  'deps.verdict.none.one': 'مفيش أي ثغرة معروفة في الباكدج دي.',
  'deps.verdict.high.one': 'ثغرة عالية واحدة، بتتصلح قبل الـrelease.',
  'deps.verdict.critical.one': 'ثغرة خطيرة واحدة، متطلعش النسخة دي.',
  'deps.verdict.medium.one':
      'مفيش حاجة عالية، فيه ثغرة متوسطة واحدة تصلحها لما تقدر.',
  'deps.class.signature.problem':
      '{package} {version} بيقبل توقيع أو فحص سلامة كان المفروض يرفضه، أو مش بيتحقق منه أصلاً.',
  'deps.class.signature.impact':
      'أي حد يقدر يعمل توكن أو بيانات من عنده يقدر يقدّمها على إنها صادرة من تطبيقك، وده تسجيل دخول أو رد مزوّر.',
  'deps.header.onePackage': '{vulns} مشاكل في باكدج واحد',
};
