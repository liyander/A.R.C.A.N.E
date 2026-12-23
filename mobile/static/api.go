package static

import "strings"

// The platform and library methods the engine knows. A reference gets the id of
// the first pattern it matches; classes match through inheritance, so a call on
// the app's own WebView subclass counts as a WebView call.

type sinkID uint16

const (
	apiNone sinkID = iota

	// where untrusted or interesting data enters
	apiGetIntent
	apiIntentRead // extras, data, action … of an Intent
	apiIntentBag  // getExtras, getClipData
	apiBundleRead
	apiParseURI
	apiResolverQuery
	apiResolverOpen
	apiResolverInsert
	apiCursorString
	apiColumnIndex
	apiURISegment
	apiURIHost
	apiURIBuild
	apiZipName
	apiGetText
	apiFindView
	apiPrefsGet
	apiRandom
	apiRandomNew
	apiSecureRandom
	apiSecureSeed
	apiSecureNew
	apiClock
	apiExtDir
	apiAppDir
	apiSignatures
	apiDeviceID

	// strings and collections
	apiGetBytes
	apiStringNew
	apiAppend
	apiBuilderNew
	apiToString
	apiConcat
	apiFormat
	apiCaseTrim
	apiSubstring
	apiStrCheck // contains, startsWith, endsWith, equals …
	apiMatches
	apiReplace
	apiB64Decode
	apiB64Encode
	apiCollPut
	apiJSONGet
	apiArraysFill
	apiArrayCopy
	apiKeyDecode
	apiParseNumber

	// intents and components
	apiIntentNew
	apiIntentSetExplicit // setPackage, setClass, setComponent …
	apiIntentSetData
	apiIntentPutExtra
	apiIntentFlags
	apiIntentAction
	apiIntentSelector
	apiComponentNew
	apiPendingIntent
	apiStartActivity
	apiStartForResult
	apiStartService
	apiSendBroadcast
	apiStickyBroadcast
	apiSetResult
	apiRegisterReceiver
	apiCompatRegister
	apiFilterNew
	apiFilterAdd
	apiGrantURI
	apiGetCaller
	apiCheckPermission
	apiCreatePackageContext
	apiFragmentInstantiate
	apiBundlePut

	// WebView
	apiLoadURL
	apiLoadData
	apiEvalJS
	apiAddJSInterface
	apiWebMessageListener
	apiSetJSEnabled
	apiFileAccess
	apiFileURLAccess
	apiUniversalAccess
	apiContentAccess
	apiMixedContent
	apiWebDebug
	apiSSLProceed
	apiSSLCancel
	apiSetWebViewClient
	apiSafeBrowsing

	// files and storage
	apiFileNew
	apiFileOut
	apiFileIn
	apiOpenFileOutput
	apiOpenPrivate
	apiGetPrefs
	apiPrefsPut
	apiOpenDB
	apiFilePerms
	apiFileGetName
	apiCanonical
	apiFileDelete
	apiTempFile
	apiStreamWrite
	apiParcelOpen
	apiFileProviderURI
	apiExec
	apiProcessNew
	apiOSChmod

	// databases
	apiRawQuery
	apiExecSQL
	apiDBQuery
	apiBuilderQuery
	apiBuilderStrict
	apiDBWrite
	apiValuesPut
	apiCipherDB

	// output
	apiLog
	apiTimber
	apiPrintln
	apiClip
	apiToast

	// crypto
	apiCipherGet
	apiCipherInit
	apiCipherFinal
	apiDigestGet
	apiDigestUpdate
	apiKeySpec
	apiIVSpec
	apiGCMSpec
	apiPBEKey
	apiPBEParam
	apiMacInit
	apiKeyGenBlock
	apiKeyGenInvalidate
	apiKeyGenAuth

	// network
	apiSSLContextInit
	apiSSLContextGet
	apiSetHostnameVerifier
	apiURLNew
	apiHTTPURL
	apiPinnerAdd
	apiPinnerUse
	apiHTTPPost
	apiSSLSocket

	// dynamic code, reflection, native
	apiDexLoader
	apiLoadLibrary
	apiLoadNative
	apiClassForName
	apiInvokeReflect
	apiLoadClass
	apiReadObject
	apiObjectIn
	apiXStream

	// authentication and protection
	apiBiometricAuth
	apiFingerprintAuth
	apiCryptoObjectNew
	apiAuthResultCrypto
	apiConfirmCredential
	apiSetFlagsWindow
	apiDebugger
	apiPackageInfo
	apiIntegrity
	apiInstaller
	apiSensor
	apiSMS
	apiLifecycleCallbacks
	apiValidate
)

type apiPattern struct {
	cls, name, sig string // cls "*" matches any class; sig is a prefix
}

const (
	cActivity = "Landroid/app/Activity;"
	cContext  = "Landroid/content/Context;"
	cIntent   = "Landroid/content/Intent;"
	cString   = "Ljava/lang/String;"
	cWebView  = "Landroid/webkit/WebView;"
	cURI      = "Landroid/net/Uri;"
	cFile     = "Ljava/io/File;"
	cDB       = "Landroid/database/sqlite/SQLiteDatabase;"
	cFragment = "Landroidx/fragment/app/Fragment;"
	cProvider = "Landroid/content/ContentProvider;"
	cSettings = "Landroid/webkit/WebSettings;"
)

// api lists "class->name(sig prefix" patterns. Names separated by | share a class.
var api = map[sinkID]string{
	apiGetIntent: "Landroid/app/Activity;->getIntent|getParentActivityIntent",
	apiIntentRead: "Landroid/content/Intent;->getStringExtra|getData|getDataString|getAction|getCharSequenceExtra|getStringArrayExtra|getStringArrayListExtra|getParcelableExtra|getParcelableArrayListExtra|getParcelableArrayExtra|getSerializableExtra|getIntExtra|getLongExtra|getBooleanExtra|getByteArrayExtra|getFloatExtra|getDoubleExtra|getIntArrayExtra|getShortExtra|getByteExtra|getCharExtra|getIntegerArrayListExtra|getType|getScheme|getComponent|getPackage|getSelector|getClipData " +
		"Landroidx/core/content/IntentCompat;->getParcelableExtra|getSerializableExtra|getParcelableArrayListExtra",
	apiIntentBag: "Landroid/content/Intent;->getExtras|getBundleExtra|cloneFilter|clone",
	apiBundleRead: "Landroid/os/BaseBundle;->get|getString|getInt|getLong|getBoolean|getStringArray|getDouble Landroid/os/Bundle;->get|getString|getInt|getLong|getBoolean|getStringArray|getDouble|getParcelable|getSerializable|getCharSequence|getStringArrayList|getParcelableArrayList|getByteArray|getBundle|getFloat " +
		"Landroidx/core/os/BundleCompat;->getParcelable|getSerializable|getParcelableArrayList",
	apiParseURI:       "Landroid/content/Intent;->parseUri|getIntent|getIntentOld",
	apiResolverQuery:  "Landroid/content/ContentResolver;->query Landroid/content/ContentProviderClient;->query",
	apiResolverOpen:   "Landroid/content/ContentResolver;->openInputStream|openFileDescriptor|openAssetFileDescriptor|openTypedAssetFileDescriptor",
	apiResolverInsert: "Landroid/content/ContentResolver;->insert|update|delete|bulkInsert|call",
	apiCursorString:   "Landroid/database/Cursor;->getString",
	apiColumnIndex:    "Landroid/database/Cursor;->getColumnIndex|getColumnIndexOrThrow",
	apiURISegment:     "Landroid/net/Uri;->getLastPathSegment|getPath|getPathSegments|getSchemeSpecificPart|getEncodedPath|getQueryParameter|getQuery|getFragment|getQueryParameters|toString Landroidx/documentfile/provider/DocumentFile;->getName",
	apiURIHost:        "Landroid/net/Uri;->getHost|getAuthority|getScheme|getEncodedAuthority Ljava/net/URL;->getHost|getAuthority|getProtocol Ljava/net/URI;->getHost|getAuthority|getScheme",
	apiURIBuild:       "Landroid/net/Uri;->parse|fromFile|withAppendedPath",
	apiZipName:        "Ljava/util/zip/ZipEntry;->getName Ljava/util/jar/JarEntry;->getName Lorg/apache/commons/compress/archivers/ArchiveEntry;->getName Lnet/lingala/zip4j/model/FileHeader;->getFileName",
	apiGetText:        "Landroid/widget/EditText;->getText Landroid/widget/TextView;->getText",
	apiFindView: "*->findViewById(I)|requireViewById(I) Landroidx/viewbinding/ViewBindings;->findChildViewById Landroidx/core/app/ActivityCompat;->requireViewById " +
		"Landroidx/core/view/ViewCompat;->requireViewById",
	apiPrefsGet:     "Landroid/content/SharedPreferences;->getString|getStringSet|getAll",
	apiRandom:       "Ljava/util/Random;->nextInt|nextLong|nextBytes|nextDouble|nextFloat|nextBoolean|ints|nextGaussian Ljava/lang/Math;->random Lkotlin/random/Random;->nextInt|nextLong|nextBytes|nextDouble|nextBits Lkotlin/random/Random$Default;->nextInt|nextLong|nextBytes|nextDouble Ljava/util/concurrent/ThreadLocalRandom;->nextInt|nextLong Lorg/apache/commons/lang3/RandomStringUtils;->random|randomAlphanumeric|randomNumeric|randomAlphabetic Lkotlin/ranges/RangesKt;->random Lkotlin/collections/CollectionsKt;->random|shuffled",
	apiRandomNew:    "Ljava/util/Random;-><init>",
	apiSecureRandom: "Ljava/security/SecureRandom;->nextInt|nextLong|nextBytes|generateSeed|nextDouble|nextBoolean Ljava/util/UUID;->randomUUID",
	apiSecureSeed:   "Ljava/security/SecureRandom;->setSeed",
	apiSecureNew:    "Ljava/security/SecureRandom;-><init>",
	apiClock:        "Ljava/lang/System;->currentTimeMillis|nanoTime Landroid/os/SystemClock;->elapsedRealtime|uptimeMillis Ljava/util/Date;->getTime Ljava/util/Calendar;->getTimeInMillis",
	apiExtDir:       "Landroid/os/Environment;->getExternalStorageDirectory|getExternalStoragePublicDirectory *->getExternalFilesDir(|getExternalCacheDir(|getExternalFilesDirs(|getExternalCacheDirs(|getExternalMediaDirs( Landroidx/core/content/ContextCompat;->getExternalFilesDirs|getExternalCacheDirs",
	apiAppDir:       "*->getFilesDir()|getCacheDir()|getDir(Ljava/lang/String;I)|getCodeCacheDir()|getNoBackupFilesDir()|getDataDir()|getDatabasePath(Ljava/lang/String;)|getFileStreamPath(Ljava/lang/String;)",
	apiSignatures:   "Landroid/content/pm/Signature;->toByteArray|toCharsString Landroid/content/pm/SigningInfo;->getApkContentsSigners|getSigningCertificateHistory",
	apiDeviceID:     "Landroid/telephony/TelephonyManager;->getDeviceId|getImei|getSubscriberId|getSimSerialNumber|getLine1Number|getMeid Landroid/provider/Settings$Secure;->getString",

	apiGetBytes:    "Ljava/lang/String;->getBytes|toCharArray",
	apiStringNew:   "Ljava/lang/String;-><init>",
	apiAppend:      "Ljava/lang/StringBuilder;->append Ljava/lang/StringBuffer;->append",
	apiBuilderNew:  "Ljava/lang/StringBuilder;-><init> Ljava/lang/StringBuffer;-><init>",
	apiToString:    "Ljava/lang/Object;->toString Ljava/lang/String;->valueOf|toString|intern|copyValueOf",
	apiConcat:      "Ljava/lang/String;->concat Lkotlin/jvm/internal/Intrinsics;->stringPlus",
	apiFormat:      "Ljava/lang/String;->format",
	apiCaseTrim:    "Ljava/lang/String;->toLowerCase|toUpperCase|trim|strip Lkotlin/text/StringsKt;->trim",
	apiSubstring:   "Ljava/lang/String;->substring",
	apiStrCheck:    "Ljava/lang/String;->contains|startsWith|endsWith|equals|equalsIgnoreCase|indexOf|contentEquals Ljava/lang/Object;->equals Landroid/text/TextUtils;->equals Lkotlin/jvm/internal/Intrinsics;->areEqual Lkotlin/text/StringsKt;->contains|startsWith|endsWith|equals|contains$default|startsWith$default|endsWith$default|equals$default Lkotlin/text/StringsKt__StringsJVMKt;->startsWith$default|endsWith$default|equals|equals$default|startsWith|endsWith Lkotlin/text/StringsKt__StringsKt;->contains$default|contains|startsWith$default|endsWith$default",
	apiMatches:     "Ljava/lang/String;->matches Ljava/util/regex/Pattern;->matches|matcher Lkotlin/text/Regex;->matches|containsMatchIn",
	apiReplace:     "Ljava/lang/String;->replace|replaceAll|replaceFirst",
	apiB64Decode:   "Landroid/util/Base64;->decode Ljava/util/Base64$Decoder;->decode",
	apiB64Encode:   "Landroid/util/Base64;->encode|encodeToString Ljava/util/Base64$Encoder;->encode|encodeToString",
	apiCollPut:     "Ljava/util/Map;->put Ljava/util/HashMap;->put Ljava/util/List;->add Ljava/util/ArrayList;->add Ljava/util/Collection;->add Lorg/json/JSONObject;->put|putOpt Lorg/json/JSONArray;->put Landroid/net/Uri$Builder;->appendPath|appendQueryParameter|authority|scheme|path|encodedPath|encodedAuthority|fragment|appendEncodedPath|encodedQuery|query Ljava/util/Set;->add",
	apiJSONGet:     "Lorg/json/JSONObject;->getString|optString|get|opt Lcom/google/gson/JsonObject;->get",
	apiArraysFill:  "Ljava/util/Arrays;->fill",
	apiArrayCopy:   "Ljava/lang/System;->arraycopy",
	apiKeyDecode:   "Ljava/util/Arrays;->copyOf|copyOfRange",
	apiParseNumber: "Ljava/lang/Integer;->parseInt|valueOf|toString|toHexString Ljava/lang/Long;->parseLong|valueOf|toString Ljava/lang/Boolean;->parseBoolean|valueOf",

	apiIntentNew:            "Landroid/content/Intent;-><init>",
	apiIntentSetExplicit:    "Landroid/content/Intent;->setPackage|setClass|setClassName|setComponent",
	apiIntentSetData:        "Landroid/content/Intent;->setData|setDataAndType|setDataAndNormalize|setDataAndTypeAndNormalize|setClipData|fillIn|replaceExtras",
	apiIntentPutExtra:       "Landroid/content/Intent;->putExtra|putExtras|putStringArrayListExtra|putParcelableArrayListExtra",
	apiIntentFlags:          "Landroid/content/Intent;->setFlags|addFlags|removeFlags|getFlags",
	apiIntentAction:         "Landroid/content/Intent;->setAction|addCategory|setType|setTypeAndNormalize",
	apiIntentSelector:       "Landroid/content/Intent;->setSelector",
	apiComponentNew:         "Landroid/content/ComponentName;-><init>|unflattenFromString|createRelative",
	apiPendingIntent:        "Landroid/app/PendingIntent;->getActivity|getBroadcast|getService|getActivities|getForegroundService Landroidx/core/app/PendingIntentCompat;->getActivity|getBroadcast|getService|getActivities",
	apiStartActivity:        "*->startActivity(Landroid/content/Intent;|startActivity(Landroid/content/Context;Landroid/content/Intent;|startActivityIfNeeded(Landroid/content/Intent;|startActivities([Landroid/content/Intent;|startNextMatchingActivity(Landroid/content/Intent;",
	apiStartForResult:       "*->startActivityForResult(Landroid/content/Intent;|startActivityForResult(Landroid/app/Activity;Landroid/content/Intent;|launch(Landroid/content/Intent; Landroidx/activity/result/ActivityResultLauncher;->launch",
	apiStartService:         "*->startService(Landroid/content/Intent;|startForegroundService(Landroid/content/Intent;|startForegroundService(Landroid/content/Context;Landroid/content/Intent;|bindService(Landroid/content/Intent;|stopService(Landroid/content/Intent;",
	apiSendBroadcast:        "*->sendBroadcast(Landroid/content/Intent;|sendOrderedBroadcast(Landroid/content/Intent;|sendBroadcastAsUser(Landroid/content/Intent;",
	apiStickyBroadcast:      "*->sendStickyBroadcast(Landroid/content/Intent;|sendStickyOrderedBroadcast(Landroid/content/Intent;",
	apiSetResult:            "*->setResult(ILandroid/content/Intent;",
	apiRegisterReceiver:     "*->registerReceiver(Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;",
	apiCompatRegister:       "Landroidx/core/content/ContextCompat;->registerReceiver",
	apiFilterNew:            "Landroid/content/IntentFilter;-><init>",
	apiFilterAdd:            "Landroid/content/IntentFilter;->addAction",
	apiGrantURI:             "*->grantUriPermission(Ljava/lang/String;Landroid/net/Uri;I",
	apiGetCaller:            "*->getCallingPackage(|getCallingActivity(|getReferrer(|getLaunchedFromPackage( Landroid/os/Binder;->getCallingUid|getCallingPid Landroid/content/ContentProvider;->getCallingPackage",
	apiCheckPermission:      "*->checkCallingPermission(|enforceCallingPermission(|checkCallingOrSelfPermission(|enforceCallingOrSelfPermission(|checkSignatures(|enforcePermission(|checkCallingUriPermission(|checkUriPermission(|enforceUriPermission(",
	apiCreatePackageContext: "*->createPackageContext(Ljava/lang/String;I",
	apiFragmentInstantiate:  "Landroid/app/Fragment;->instantiate Landroidx/fragment/app/Fragment;->instantiate Landroidx/fragment/app/FragmentFactory;->instantiate",
	apiBundlePut:            "Landroid/os/BaseBundle;->putString|putInt Landroid/os/Bundle;->putString|putParcelable|putSerializable|putCharSequence|putAll|putBundle|putByteArray|putStringArrayList Landroidx/core/os/BundleKt;->bundleOf",

	apiLoadURL:            "Landroid/webkit/WebView;->loadUrl|postUrl",
	apiLoadData:           "Landroid/webkit/WebView;->loadData|loadDataWithBaseURL",
	apiEvalJS:             "Landroid/webkit/WebView;->evaluateJavascript",
	apiAddJSInterface:     "Landroid/webkit/WebView;->addJavascriptInterface",
	apiWebMessageListener: "Landroidx/webkit/WebViewCompat;->addWebMessageListener|addDocumentStartJavaScript",
	apiSetJSEnabled:       "Landroid/webkit/WebSettings;->setJavaScriptEnabled",
	apiFileAccess:         "Landroid/webkit/WebSettings;->setAllowFileAccess",
	apiFileURLAccess:      "Landroid/webkit/WebSettings;->setAllowFileAccessFromFileURLs",
	apiUniversalAccess:    "Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs",
	apiContentAccess:      "Landroid/webkit/WebSettings;->setAllowContentAccess",
	apiMixedContent:       "Landroid/webkit/WebSettings;->setMixedContentMode",
	apiWebDebug:           "Landroid/webkit/WebView;->setWebContentsDebuggingEnabled",
	apiSSLProceed:         "Landroid/webkit/SslErrorHandler;->proceed",
	apiSSLCancel:          "Landroid/webkit/SslErrorHandler;->cancel",
	apiSetWebViewClient:   "Landroid/webkit/WebView;->setWebViewClient",
	apiSafeBrowsing:       "Landroid/webkit/WebSettings;->setSafeBrowsingEnabled",

	apiFileNew:         "Ljava/io/File;-><init> Ljava/nio/file/Paths;->get Ljava/nio/file/Path;->resolve|of Lkotlin/io/FilesKt;->resolve Lkotlin/io/FilesKt__UtilsKt;->resolve",
	apiFileOut:         "Ljava/io/FileOutputStream;-><init> Ljava/io/FileWriter;-><init> Ljava/io/RandomAccessFile;-><init> Ljava/nio/file/Files;->newOutputStream|write|copy|move Lokio/Okio;->sink Lokio/Okio__JvmOkioKt;->sink Lkotlin/io/FilesKt;->writeText$default|writeText|writeBytes|copyTo$default|copyTo|appendText$default Lkotlin/io/FilesKt__FileReadWriteKt;->writeText$default|writeText|writeBytes Lkotlin/io/FilesKt__UtilsKt;->copyTo$default|copyTo Lorg/apache/commons/io/FileUtils;->copyInputStreamToFile|writeStringToFile|writeByteArrayToFile|copyFile Ljava/io/PrintWriter;-><init>(Ljava/io/File;|<init>(Ljava/lang/String;",
	apiFileIn:          "Ljava/io/FileInputStream;-><init> Ljava/io/FileReader;-><init> Ljava/util/Scanner;-><init>(Ljava/io/File; Lkotlin/io/FilesKt;->readText$default|readText|readBytes Lkotlin/io/FilesKt__FileReadWriteKt;->readText$default|readText|readBytes Ljava/nio/file/Files;->newInputStream|readAllBytes",
	apiOpenFileOutput:  "*->openFileOutput(Ljava/lang/String;I",
	apiOpenPrivate:     "*->openFileInput(Ljava/lang/String;",
	apiGetPrefs:        "*->getSharedPreferences(Ljava/lang/String;I|getPreferences(I",
	apiPrefsPut:        "Landroid/content/SharedPreferences$Editor;->putString|putStringSet",
	apiOpenDB:          "*->openOrCreateDatabase(Ljava/lang/String;I",
	apiFilePerms:       "Ljava/io/File;->setReadable(ZZ|setWritable(ZZ|setExecutable(ZZ",
	apiFileGetName:     "Ljava/io/File;->getName Lorg/apache/commons/io/FilenameUtils;->getName Lkotlin/io/FilesKt;->getNameWithoutExtension",
	apiCanonical:       "Ljava/io/File;->getCanonicalPath|getCanonicalFile Ljava/nio/file/Path;->normalize|startsWith|toRealPath Lkotlin/io/FilesKt;->normalize",
	apiFileDelete:      "Ljava/io/File;->delete Lkotlin/io/FilesKt;->deleteRecursively Lkotlin/io/FilesKt__UtilsKt;->deleteRecursively",
	apiTempFile:        "Ljava/io/File;->createTempFile",
	apiStreamWrite:     "Ljava/io/OutputStream;->write Ljava/io/FileOutputStream;->write Ljava/io/Writer;->write|append Ljava/io/OutputStreamWriter;->write|append Ljava/io/FileWriter;->write|append Ljava/io/BufferedWriter;->write Ljava/io/PrintWriter;->print|println|write",
	apiParcelOpen:      "Landroid/os/ParcelFileDescriptor;->open",
	apiFileProviderURI: "Landroidx/core/content/FileProvider;->getUriForFile Landroid/support/v4/content/FileProvider;->getUriForFile",
	apiExec:            "Ljava/lang/Runtime;->exec",
	apiProcessNew:      "Ljava/lang/ProcessBuilder;-><init>|command",
	apiOSChmod:         "Landroid/system/Os;->chmod",

	apiRawQuery:      "Landroid/database/sqlite/SQLiteDatabase;->rawQuery|rawQueryWithFactory|compileStatement Lnet/sqlcipher/database/SQLiteDatabase;->rawQuery|compileStatement Landroidx/sqlite/db/SimpleSQLiteQuery;-><init> Landroidx/sqlite/db/SupportSQLiteDatabase;->query(Ljava/lang/String;",
	apiExecSQL:       "Landroid/database/sqlite/SQLiteDatabase;->execSQL Lnet/sqlcipher/database/SQLiteDatabase;->execSQL Landroidx/sqlite/db/SupportSQLiteDatabase;->execSQL",
	apiDBQuery:       "Landroid/database/sqlite/SQLiteDatabase;->query|queryWithFactory|delete|update Lnet/sqlcipher/database/SQLiteDatabase;->query|delete|update",
	apiBuilderQuery:  "Landroid/database/sqlite/SQLiteQueryBuilder;->query|appendWhere|buildQuery|delete|update",
	apiBuilderStrict: "Landroid/database/sqlite/SQLiteQueryBuilder;->setStrict|setProjectionMap|setStrictGrammar|setStrictColumns",
	apiDBWrite:       "Landroid/database/sqlite/SQLiteDatabase;->insert|insertOrThrow|replace|insertWithOnConflict|updateWithOnConflict",
	apiValuesPut:     "Landroid/content/ContentValues;->put",
	apiCipherDB:      "Lnet/sqlcipher/database/SQLiteOpenHelper;->getWritableDatabase|getReadableDatabase Lnet/sqlcipher/database/SQLiteDatabase;->openOrCreateDatabase|openDatabase Lnet/zetetic/database/sqlcipher/SupportOpenHelperFactory;-><init> Lnet/sqlcipher/database/SupportFactory;-><init>",

	apiLog:     "Landroid/util/Log;->v|d|i|w|e|wtf|println",
	apiTimber:  "Ltimber/log/Timber;->v|d|i|w|e Ltimber/log/Timber$Tree;->v|d|i|w|e Ltimber/log/Timber$Forest;->v|d|i|w|e Lorg/slf4j/Logger;->debug|info|warn|error|trace Ljava/util/logging/Logger;->info|warning|severe|fine|log",
	apiPrintln: "Ljava/io/PrintStream;->println|print",
	apiClip:    "Landroid/content/ClipData;->newPlainText|newHtmlText Landroid/text/ClipboardManager;->setText Landroid/content/ClipboardManager;->setText",
	apiToast:   "Landroid/widget/Toast;->makeText",

	apiCipherGet:        "Ljavax/crypto/Cipher;->getInstance",
	apiCipherInit:       "Ljavax/crypto/Cipher;->init",
	apiCipherFinal:      "Ljavax/crypto/Cipher;->doFinal|update",
	apiDigestGet:        "Ljava/security/MessageDigest;->getInstance",
	apiDigestUpdate:     "Ljava/security/MessageDigest;->update|digest",
	apiKeySpec:          "Ljavax/crypto/spec/SecretKeySpec;-><init> Ljavax/crypto/spec/DESKeySpec;-><init> Ljavax/crypto/spec/DESedeKeySpec;-><init>",
	apiIVSpec:           "Ljavax/crypto/spec/IvParameterSpec;-><init>",
	apiGCMSpec:          "Ljavax/crypto/spec/GCMParameterSpec;-><init>",
	apiPBEKey:           "Ljavax/crypto/spec/PBEKeySpec;-><init>",
	apiPBEParam:         "Ljavax/crypto/spec/PBEParameterSpec;-><init>",
	apiMacInit:          "Ljavax/crypto/Mac;->init",
	apiKeyGenBlock:      "Landroid/security/keystore/KeyGenParameterSpec$Builder;->setBlockModes|setRandomizedEncryptionRequired",
	apiKeyGenInvalidate: "Landroid/security/keystore/KeyGenParameterSpec$Builder;->setInvalidatedByBiometricEnrollment",
	apiKeyGenAuth:       "Landroid/security/keystore/KeyGenParameterSpec$Builder;->setUserAuthenticationRequired",

	apiSSLContextInit:      "Ljavax/net/ssl/SSLContext;->init",
	apiSSLContextGet:       "Ljavax/net/ssl/SSLContext;->getInstance",
	apiSetHostnameVerifier: "Ljavax/net/ssl/HttpsURLConnection;->setHostnameVerifier|setDefaultHostnameVerifier Lokhttp3/OkHttpClient$Builder;->hostnameVerifier Lorg/apache/http/conn/ssl/SSLSocketFactory;->setHostnameVerifier",
	apiURLNew:              "Ljava/net/URL;-><init>",
	apiHTTPURL:             "Lokhttp3/Request$Builder;->url Lretrofit2/Retrofit$Builder;->baseUrl Lokhttp3/HttpUrl;->parse|get Lokhttp3/HttpUrl$Companion;->get|parse Lcom/android/volley/toolbox/StringRequest;-><init> Lorg/apache/http/client/methods/HttpGet;-><init> Lorg/apache/http/client/methods/HttpPost;-><init>",
	apiPinnerAdd:           "Lokhttp3/CertificatePinner$Builder;->add",
	apiPinnerUse:           "Lokhttp3/OkHttpClient$Builder;->certificatePinner",
	apiHTTPPost:            "Lokhttp3/Request$Builder;->post|put|delete|patch|method Ljava/net/HttpURLConnection;->setRequestMethod",
	apiSSLSocket:           "Ljavax/net/ssl/SSLSocketFactory;->createSocket",

	apiDexLoader:     "Ldalvik/system/DexClassLoader;-><init> Ldalvik/system/PathClassLoader;-><init> Ldalvik/system/InMemoryDexClassLoader;-><init> Ldalvik/system/DexFile;-><init>|loadDex Ldalvik/system/DelegateLastClassLoader;-><init>",
	apiLoadLibrary:   "Ljava/lang/System;->loadLibrary Ljava/lang/Runtime;->loadLibrary",
	apiLoadNative:    "Ljava/lang/System;->load Ljava/lang/Runtime;->load",
	apiClassForName:  "Ljava/lang/Class;->forName",
	apiInvokeReflect: "Ljava/lang/reflect/Method;->invoke",
	apiLoadClass:     "Ljava/lang/ClassLoader;->loadClass",
	apiReadObject:    "Ljava/io/ObjectInputStream;->readObject|readUnshared",
	apiObjectIn:      "Ljava/io/ObjectInputStream;-><init>",
	apiXStream:       "Lcom/thoughtworks/xstream/XStream;->fromXML Lorg/yaml/snakeyaml/Yaml;->load Lcom/esotericsoftware/kryo/Kryo;->readClassAndObject",

	apiBiometricAuth:      "Landroidx/biometric/BiometricPrompt;->authenticate Landroid/hardware/biometrics/BiometricPrompt;->authenticate",
	apiFingerprintAuth:    "Landroid/hardware/fingerprint/FingerprintManager;->authenticate Landroidx/core/hardware/fingerprint/FingerprintManagerCompat;->authenticate Landroid/support/v4/hardware/fingerprint/FingerprintManagerCompat;->authenticate",
	apiCryptoObjectNew:    "Landroidx/biometric/BiometricPrompt$CryptoObject;-><init> Landroid/hardware/biometrics/BiometricPrompt$CryptoObject;-><init> Landroid/hardware/fingerprint/FingerprintManager$CryptoObject;-><init>",
	apiAuthResultCrypto:   "Landroidx/biometric/BiometricPrompt$AuthenticationResult;->getCryptoObject Landroid/hardware/biometrics/BiometricPrompt$AuthenticationResult;->getCryptoObject Landroid/hardware/fingerprint/FingerprintManager$AuthenticationResult;->getCryptoObject",
	apiConfirmCredential:  "Landroid/app/KeyguardManager;->createConfirmDeviceCredentialIntent",
	apiSetFlagsWindow:     "Landroid/view/Window;->setFlags|addFlags",
	apiDebugger:           "Landroid/os/Debug;->isDebuggerConnected|waitingForDebugger",
	apiPackageInfo:        "Landroid/content/pm/PackageManager;->getPackageInfo",
	apiIntegrity:          "Lcom/google/android/play/core/integrity/IntegrityManager;->requestIntegrityToken Lcom/google/android/gms/safetynet/SafetyNetClient;->attest Lcom/google/android/play/core/integrity/StandardIntegrityManager;->prepareIntegrityToken",
	apiInstaller:          "Landroid/content/pm/PackageManager;->getInstallerPackageName|getInstallSourceInfo",
	apiSensor:             "Landroid/hardware/SensorManager;->getDefaultSensor",
	apiSMS:                "Landroid/telephony/SmsManager;->sendTextMessage",
	apiLifecycleCallbacks: "Landroid/app/Application;->registerActivityLifecycleCallbacks Landroidx/lifecycle/ProcessLifecycleOwner;->get",
	apiValidate:           "Ljava/security/cert/X509Certificate;->checkValidity|verify|getPublicKey|getEncoded Ljavax/net/ssl/X509TrustManager;->checkServerTrusted Landroid/net/http/X509TrustManagerExtensions;->checkServerTrusted",
}

type apiEntry struct {
	cls, sig string
	id       sinkID
}

var apiByName = buildAPI()

func buildAPI() map[string][]apiEntry {
	out := map[string][]apiEntry{}
	for id := apiNone + 1; id <= apiValidate; id++ {
		for _, p := range strings.Fields(api[id]) {
			cls, names, ok := strings.Cut(p, "->")
			if !ok {
				panic("static: bad API pattern " + p)
			}
			for _, n := range strings.Split(names, "|") {
				sig := ""
				if i := strings.IndexByte(n, '('); i >= 0 {
					n, sig = n[:i], n[i:]
				}
				out[n] = append(out[n], apiEntry{cls, sig, id})
			}
		}
	}
	return out
}

// nearRoot are types whose hierarchy ends at Object, so that a miss on the name
// alone needs no walk.
func (p *program) matchAPI(r *mref) sinkID {
	es := apiByName[r.name]
	if len(es) == 0 {
		return apiNone
	}
	for _, e := range es {
		if e.cls == r.cls && strings.HasPrefix(r.sig, e.sig) {
			return e.id
		}
	}
	for _, e := range es {
		if e.cls == "*" && strings.HasPrefix(r.sig, e.sig) {
			return e.id
		}
	}
	if r.cls == "" || r.cls[0] != 'L' {
		return apiNone
	}
	var found sinkID
	if p.byName[r.cls] != nil { // a class of the app: look at what it extends
		if r.name == "<init>" {
			return apiNone // constructors are not inherited
		}
		p.supers(r.cls, func(n string) bool {
			for _, e := range es {
				if e.cls == n && strings.HasPrefix(r.sig, e.sig) {
					found = e.id
					return true
				}
			}
			return false
		})
		if found != apiNone {
			return found
		}
	}
	for _, e := range es { // platform subclasses, which the app does not contain
		if s := platformSuper[r.cls]; s != nil && strings.HasPrefix(r.sig, e.sig) {
			for _, n := range s {
				if n == e.cls {
					return e.id
				}
			}
		}
	}
	if r.name == "toString" && r.sig == "()Ljava/lang/String;" {
		return apiToString
	}
	return apiNone
}

// platformSuper lists the platform types whose inherited methods matter here.
var platformSuper = map[string][]string{
	"Landroid/widget/AutoCompleteTextView;": {"Landroid/widget/EditText;"}, "Landroid/text/Editable;": nil,
	"Landroid/database/sqlite/SQLiteCursor;": {"Landroid/database/Cursor;"}, "Landroid/database/MatrixCursor;": {"Landroid/database/Cursor;"},
	"Landroid/preference/PreferenceActivity;": {cActivity}, "Landroid/app/ListActivity;": {cActivity}, "Landroid/app/NativeActivity;": {cActivity},
	"Ljavax/net/ssl/HttpsURLConnection;": {"Ljava/net/HttpURLConnection;"}, "Ljava/util/jar/JarEntry;": {"Ljava/util/zip/ZipEntry;"},
	"Landroid/util/JsonWriter;": {"Ljava/io/Writer;"}, "Ljava/io/BufferedOutputStream;": {"Ljava/io/OutputStream;"}, "Ljava/io/StringWriter;": nil,
	"Ljava/util/LinkedHashMap;": {"Ljava/util/Map;"}, "Ljava/util/TreeMap;": {"Ljava/util/Map;"}, "Ljava/util/LinkedList;": {"Ljava/util/List;"},
	"Ljava/util/HashSet;": {"Ljava/util/Set;"},
}
