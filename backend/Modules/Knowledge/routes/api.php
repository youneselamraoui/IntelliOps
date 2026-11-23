<?php

use Illuminate\Support\Facades\Route;
use Modules\Knowledge\Http\Controllers\KnowledgeController;

Route::middleware(['auth:sanctum'])->prefix('v1')->group(function () {
    Route::apiResource('knowledge', KnowledgeController::class)->names('knowledge');
});
