<?php

/*
 * سبعة حسابات لقاعدة البيانات، واحد لكل جزء من النظام. تعمل كل حاوية بحسابها وحده:
 * لا تحمل إلا كلمة مروره، فلا ينفعها ذكر أسماء البقية هنا.
 */

$secret = static function (string $name): ?string {
    $file = env($name.'_FILE');
    if (is_string($file) && $file !== '' && is_readable($file)) {
        return trim((string) file_get_contents($file));
    }

    return env($name);
};

$connection = static fn (string $role): array => [
    'driver' => 'pgsql',
    'host' => env('DB_HOST', '127.0.0.1'),
    'port' => env('DB_PORT', '5432'),
    'database' => env('DB_DATABASE', 'asas'),
    'username' => $role,
    'password' => $secret('DB_PASSWORD'),
    'charset' => 'utf8',
    'prefix' => '',
    'search_path' => $role === 'asas_migrator' ? 'system' : null,
    'application_name' => $role,
    'sslmode' => env('DB_SSLMODE', 'prefer'),
    'sslrootcert' => env('DB_SSLROOTCERT'),
    'sslcert' => env('DB_SSLCERT'),
    'sslkey' => env('DB_SSLKEY'),
    'connect_timeout' => 5,
];

$apps = ['api' => 'asas_api', 'worker' => 'asas_worker', 'panel' => 'asas_panel', 'confirm' => 'asas_confirm', 'owner-panel' => 'asas_owner_panel', 'owner-confirm' => 'asas_owner_confirm', 'migrator' => 'asas_migrator'];

return [
    'default' => env('ASAS_APP', 'api'),
    'connections' => array_map($connection, $apps),
    'migrations' => ['table' => 'migrations', 'update_date_on_publish' => false],
];
