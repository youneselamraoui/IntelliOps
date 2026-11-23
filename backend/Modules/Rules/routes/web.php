<?php

use Illuminate\Support\Facades\Route;
use Modules\Rules\Http\Controllers\RulesController;

Route::middleware(['auth', 'verified'])->group(function () {
    Route::resource('rules', RulesController::class)->names('rules');
});
