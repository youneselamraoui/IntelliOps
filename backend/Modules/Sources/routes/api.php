<?php

use Illuminate\Support\Facades\Route;
use Modules\Sources\Http\Controllers\SourcesController;

Route::middleware(['auth:sanctum'])->prefix('v1')->group(function () {
    Route::apiResource('sources', SourcesController::class)->names('sources');
});
