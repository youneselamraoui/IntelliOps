<?php

use Illuminate\Support\Facades\Route;
use Modules\Incidents\Http\Controllers\IncidentsController;

Route::middleware(['auth', 'verified'])->group(function () {
    Route::resource('incidents', IncidentsController::class)->names('incidents');
});
