<?php

use Illuminate\Support\Facades\Route;
use Modules\Knowledge\Http\Controllers\KnowledgeController;

Route::middleware(['auth', 'verified'])->group(function () {
    Route::resource('knowledge', KnowledgeController::class)->names('knowledge');
});
