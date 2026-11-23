<?php

use Illuminate\Support\Facades\Route;
use Modules\Sources\Http\Controllers\SourcesController;

Route::middleware(['auth', 'verified'])->group(function () {
    Route::resource('sources', SourcesController::class)->names('sources');
});
