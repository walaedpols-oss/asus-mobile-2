<?php

namespace Tests\Db;

use Tests\DatabaseTestCase;

final class WorldTest extends DatabaseTestCase
{
    public function test_world_is_ready_and_books_are_balanced(): void
    {
        $this->assertSame('open', $this->w->value('select core.general_lock_state()'));
        $this->assertSame(10, (int) $this->w->value('select count(*) from core.accounts'));
        $this->w->fund('agent', 50_000_00);
        $this->assertSame(50_000_00, $this->w->balance('agent'));
        $this->assertBooksBalanced();
    }
}
