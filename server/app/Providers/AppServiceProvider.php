<?php

namespace App\Providers;

use App\Database\DbSession;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // جلسة قاعدة البيانات لطلب واحد: حساب هذه الحاوية، ثم رمز صاحب الطلب بعد قراءته
        $this->app->scoped(DbSession::class, static fn (): DbSession => new DbSession(DB::connection(config('asas.app')), null, app()->bound(Request::class) ? request()->attributes->get('trace_id') : null));
    }

    public function boot(): void {}

    /** كل حاوية تسجّل مساراتها وحدها. */
    public static function routes(): void
    {
        Route::get('/up', static fn () => response('ok', 200, ['Cache-Control' => 'no-store']));
        match (config('asas.app')) {
            'api' => Route::prefix('v1')->group(base_path('routes/api.php')),
            'confirm', 'owner-confirm' => Route::group([], base_path('routes/confirm.php')),
            default => null,
        };
    }
}
