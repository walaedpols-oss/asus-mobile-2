<?php

use App\Exceptions\DomainError;
use App\Providers\AppServiceProvider;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Request;

return Application::configure(basePath: dirname(__DIR__))
    // المسارات تُسجَّل في AppServiceProvider حسب الحاوية: لا تعرف حاوية الواجهة مسارات اللوحة ولا العكس
    ->withRouting(commands: __DIR__.'/../routes/console.php', using: static fn () => AppServiceProvider::routes())
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->trustProxies(at: explode(',', (string) env('TRUSTED_PROXIES', '127.0.0.1')));
        $middleware->use([
            Illuminate\Http\Middleware\TrustProxies::class,
            Illuminate\Http\Middleware\ValidatePostSize::class,
            App\Http\Middleware\TraceRequest::class,
        ]);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        $exceptions->dontReport([DomainError::class]);
        $exceptions->shouldRenderJsonWhen(static fn (Request $request): bool => $request->is('v1/*') || $request->expectsJson());
        $exceptions->render(static function (DomainError $e, Request $request) {
            if ($request->is('v1/*') || $request->expectsJson()) {
                $response = response()->json(['error' => $e->toArray()], $e->status(), [], JSON_UNESCAPED_UNICODE);

                return $e->retryAfter === null ? $response : $response->header('Retry-After', (string) $e->retryAfter);
            }

            return null;
        });
    })->create();
