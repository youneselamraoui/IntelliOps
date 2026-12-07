<?php

use Illuminate\Support\Facades\Route;
use Modules\Analysis\Http\Controllers\AnalysisController;

Route::middleware(['auth:sanctum'])->prefix('v1')->group(function () {
    Route::apiResource('analyses', AnalysisController::class)->names('analysis');
});
