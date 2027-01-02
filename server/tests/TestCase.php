<?php

namespace Tests;

use App\Exceptions\DomainError;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        DomainError::$keepOriginal = true;
    }
}
