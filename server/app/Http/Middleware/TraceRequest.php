<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Response;

/** رقم تتبع لكل طلب، يُكتب في السجل وفي سجل التدقيق بدل أي رمز جلسة. لا يُقبل من الخارج. */
final class TraceRequest
{
    public function handle(Request $request, Closure $next): Response
    {
        $trace = Str::lower((string) Str::ulid());
        $request->attributes->set('trace_id', $trace);
        $response = $next($request);
        $response->headers->set('X-Trace-Id', $trace);

        return $response;
    }
}
