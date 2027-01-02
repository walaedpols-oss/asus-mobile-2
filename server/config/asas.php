<?php

/*
 * إعدادات تخص كل حاوية. لا قيمة سرية هنا: الأسرار من متغيرات البيئة أو من ملفات الأسرار وحدها.
 * asas.app يحدد الحاوية: أي مسارات تعمل فيها، وبأي حساب تدخل قاعدة البيانات.
 */

$secret = static function (string $name): ?string {
    $file = env($name.'_FILE');
    if (is_string($file) && $file !== '' && is_readable($file)) {
        return trim((string) file_get_contents($file));
    }
    $value = env($name);

    return is_string($value) && $value !== '' ? $value : null;
};

return [
    // api | panel | confirm | owner-panel | owner-confirm | worker | migrator
    'app' => env('ASAS_APP', 'api'),

    // live | test. يجب أن يساوي نوع البيئة المحفوظ في قاعدة البيانات، وإلا لا تعمل الحاوية
    'environment' => env('ASAS_ENVIRONMENT', 'test'),

    // زوج ثابت لكل صفحة تأكيد، ونسخة منه في اللوحة التابعة لها. لا يُقرأ من الطلب ولا من القاعدة
    'confirm' => [
        'origin' => env('CONFIRM_ORIGIN'),
        'rp_id' => env('CONFIRM_RP_ID'),
    ],
    'panel_url' => env('PANEL_URL'),

    // الفلفل خارج القاعدة. يُضاف رقم جديد عند التدوير، ويبقى القديم حتى يدخل صاحبه مرة
    'peppers' => array_filter([1 => $secret('PIN_PEPPER'), 2 => $secret('PIN_PEPPER_2')]),
    'pepper_version' => (int) env('PIN_PEPPER_VERSION', 1),

    // مفتاح عام تُغلق به أسرار المزوّدين والرسائل. لا يفتحها إلا خادم المهام
    'seal_public_key' => $secret('SEAL_PUBLIC_KEY'),
    'seal_secret_key' => $secret('SEAL_SECRET_KEY'),
    // مفتاح تشفير أرقام الهويات وصورها والأكواد، ومفتاح بصمتها لكشف التكرار
    'field_key' => $secret('FIELD_KEY'),
    'hash_key' => $secret('HASH_KEY'),

    'egress' => [
        'proxy' => env('EGRESS_PROXY'),
        'cert' => env('EGRESS_CLIENT_CERT'),
        'key' => env('EGRESS_CLIENT_KEY'),
        'ca' => env('EGRESS_CA'),
    ],

    'sms' => ['driver' => env('SMS_DRIVER', 'none')],
    'push' => ['driver' => env('PUSH_DRIVER', 'none'), 'credentials' => env('FCM_CREDENTIALS_FILE'), 'project' => env('FCM_PROJECT')],
    'mail' => ['driver' => env('OWNER_MAIL_DRIVER', 'log')],

    'app_download_url' => env('APP_DOWNLOAD_URL'),
];
