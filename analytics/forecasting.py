"""
Time-series trend and forecasting helpers for CYBERPULSE.

Uses strictly chronological train/test splits to evaluate out-of-sample error
(MAE and RMSE) — never random shuffles and never fabricated accuracy values.
Forecasts reflect historical catalog volume/score trends only, NOT future attacks.
"""

from __future__ import annotations

import warnings

import numpy as np
import pandas as pd
from statsmodels.tsa.holtwinters import ExponentialSmoothing


def _fit_and_predict_ets(values: np.ndarray, horizon: int) -> np.ndarray:
    """Fit Exponential Smoothing safely with automatic fallback for short/flat series."""
    clean = np.asarray(values, dtype=float)
    if len(clean) < 3 or np.allclose(clean, clean[0]):
        return np.repeat(float(np.mean(clean)), horizon)

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            use_trend = "add" if len(clean) >= 6 else None
            model = ExponentialSmoothing(
                clean,
                trend=use_trend,
                damped_trend=bool(use_trend),
                seasonal=None,
                initialization_method="estimated",
            )
            fitted = model.fit(optimized=True)
            preds = fitted.forecast(horizon)
            return np.asarray(preds, dtype=float)
    except Exception:
        # Safe fallback: mean of last 3 observations
        return np.repeat(float(np.mean(clean[-3:])), horizon)


def _fit_and_predict_ma(values: np.ndarray, horizon: int, window: int = 3) -> np.ndarray:
    """Simple rolling moving-average baseline forecast."""
    clean = np.asarray(values, dtype=float)
    w = max(1, min(window, len(clean)))
    return np.repeat(float(np.mean(clean[-w:])), horizon)


def _forecast_values(values: np.ndarray, horizon: int, model_name: str) -> np.ndarray:
    if model_name == "Moving Average (3-mo)":
        return _fit_and_predict_ma(values, horizon, window=3)
    return _fit_and_predict_ets(values, horizon)


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> tuple[float | None, float | None]:
    if len(y_true) == 0:
        return None, None
    errors = np.asarray(y_true, dtype=float) - np.asarray(y_pred, dtype=float)
    mae = float(np.mean(np.abs(errors)))
    rmse = float(np.sqrt(np.mean(errors ** 2)))
    return round(mae, 2), round(rmse, 2)


def _linear_trend(values: np.ndarray) -> np.ndarray:
    """Compute a simple linear trend line across sequential monthly periods."""
    n = len(values)
    if n < 2:
        return values.astype(float)
    x = np.arange(n, dtype=float)
    slope, intercept = np.polyfit(x, np.asarray(values, dtype=float), 1)
    return slope * x + intercept


def build_monthly_forecast(
    df: pd.DataFrame,
    date_col: str,
    primary_col: str,
    secondary_col: str,
    horizon: int = 4,
    model_name: str = "Exponential Smoothing (ETS)",
    primary_bounds: tuple[float, float] = (0.0, 10.0),
    secondary_bounds: tuple[float, float] = (0.0, 1_000_000.0),
    primary_round: int = 2,
    secondary_round: int = 0,
) -> dict:
    """
    Build historical + forecasted monthly dataframe with chronological evaluation metrics.

    Returns dict with:
      - combined: DataFrame containing actual + forecast rows and trend columns
      - metrics: MAE/RMSE on chronological holdout for primary and secondary series
      - holdout_months: number of held-out test months used for evaluation
    """
    if df.empty or len(df) < 2:
        return {
            "combined": pd.DataFrame(),
            "metrics": {
                "primary_mae": None,
                "primary_rmse": None,
                "secondary_mae": None,
                "secondary_rmse": None,
            },
            "holdout_months": 0,
        }

    work = df.sort_values(date_col).reset_index(drop=True).copy()
    work["period_dt"] = pd.to_datetime(work[date_col] + "-01")

    y1 = pd.to_numeric(work[primary_col], errors="coerce").fillna(0.0).to_numpy(dtype=float)
    y2 = pd.to_numeric(work[secondary_col], errors="coerce").fillna(0.0).to_numpy(dtype=float)

    # Strict chronological train/test split for honest error evaluation
    n = len(work)
    holdout = min(3, max(1, n // 4)) if n >= 5 else 0
    if holdout > 0:
        train_len = n - holdout
        pred1_test = np.clip(_forecast_values(y1[:train_len], holdout, model_name), *primary_bounds)
        pred2_test = np.clip(_forecast_values(y2[:train_len], holdout, model_name), *secondary_bounds)
        p_mae, p_rmse = _compute_metrics(y1[train_len:], pred1_test)
        s_mae, s_rmse = _compute_metrics(y2[train_len:], pred2_test)
    else:
        p_mae = p_rmse = s_mae = s_rmse = None

    # Refit on all observed history to forecast future months
    fc1 = np.clip(_forecast_values(y1, horizon, model_name), *primary_bounds)
    fc2 = np.clip(_forecast_values(y2, horizon, model_name), *secondary_bounds)

    fc1 = np.round(fc1, primary_round)
    fc2 = np.round(fc2, secondary_round)

    last_dt = work["period_dt"].iloc[-1]
    future_dates = [last_dt + pd.DateOffset(months=i + 1) for i in range(horizon)]

    hist_rows = pd.DataFrame(
        {
            "month": work["period_dt"].dt.strftime("%Y-%m"),
            "label": work["period_dt"].dt.strftime("%b '%y"),
            "primary_val": np.round(y1, primary_round),
            "secondary_val": np.round(y2, secondary_round),
            "is_forecast": False,
        }
    )
    fc_rows = pd.DataFrame(
        {
            "month": [d.strftime("%Y-%m") for d in future_dates],
            "label": [d.strftime("%b '%y") for d in future_dates],
            "primary_val": fc1,
            "secondary_val": fc2,
            "is_forecast": True,
        }
    )

    combined = pd.concat([hist_rows, fc_rows], ignore_index=True)
    combined["primary_trend"] = np.clip(
        _linear_trend(combined["primary_val"].to_numpy(dtype=float)),
        *primary_bounds,
    )
    combined["secondary_trend"] = np.clip(
        _linear_trend(combined["secondary_val"].to_numpy(dtype=float)),
        *secondary_bounds,
    )

    return {
        "combined": combined,
        "metrics": {
            "primary_mae": p_mae,
            "primary_rmse": p_rmse,
            "secondary_mae": s_mae,
            "secondary_rmse": s_rmse,
        },
        "holdout_months": holdout,
    }
