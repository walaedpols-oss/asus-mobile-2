<?php

use App\Database\SqlInstaller;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/*
 * أول تركيب للقاعدة كاملة من ملفات SQL. بعد أول تشغيل فعلي لا يُعدَّل ملف في database/schema،
 * بل تُضاف ترقية جديدة. أما الدوال فتُعاد كلها بالأمر asas:procedures عند كل نشر.
 */
return new class extends Migration
{
    public function up(): void
    {
        (new SqlInstaller(DB::connection($this->getConnection())))->install((string) config('asas.environment'));
    }

    public function down(): void
    {
        throw new RuntimeException('لا يُلغى تركيب القاعدة: القيود والحسابات لا تُحذف.');
    }
};
