module Features.Stealthy
  ( StealthyScores(..)
  , computeStealthy
  ) where

import CSVReader

data StealthyScores = StealthyScores
  { ssBeaconing      :: Double
  , ssLowRate        :: Double
  , ssDNSTunnel      :: Double
  , ssPayloadAnomaly :: Double
  , ssComposite      :: Double
  } deriving (Show)

clamp :: Double -> Double
clamp x = max 0.0 (min 1.0 x)

computeStealthy :: FlowRow -> StealthyScores
computeStealthy row =
    let
        -- Beaconing: low coefficient of variation in inter-arrival time
        -- means packets arrive at very regular intervals -> beaconing behaviour
        stdDev        = sqrt (max 0.0 (frVariance row))
        coV           = if frIAT row > 0 then stdDev / frIAT row else 999.0
        beaconingScore = clamp (1.0 - coV)

        -- Low-rate score: slow, persistent flows that stay under detection
        -- thresholds. frNumber is packets-per-window (max ~10 in this dataset),
        -- so we check >= 5 (half the window) rather than > 20 / > 10.
        lowRateScore
            | frRate row < 10.0 && frNumber row >= 5.0 = 1.0
            | frRate row < 50.0 && frNumber row >= 3.0 = 0.5
            | otherwise                                = 0.0

        -- DNS tunnelling: high DNS ratio combined with large, variable payloads
        dnsTunnelScore
            | frDNS row > 0.3 && frVariance row > 1000.0 && frAvg row > 200.0 = 1.0
            | frDNS row > 0.1 && frVariance row > 500.0                        = 0.5
            | otherwise                                                         = 0.0

        -- Payload anomaly: high coefficient of variation in packet sizes
        normalizedStd      = if frAvg row > 0 then frStd row / frAvg row else 0.0
        payloadAnomalyScore = clamp (normalizedStd / 2.0)

        -- Composite weighted score
        composite = 0.3 * beaconingScore
                  + 0.2 * lowRateScore
                  + 0.3 * dnsTunnelScore
                  + 0.2 * payloadAnomalyScore

    in StealthyScores
        { ssBeaconing      = beaconingScore
        , ssLowRate        = lowRateScore
        , ssDNSTunnel      = dnsTunnelScore
        , ssPayloadAnomaly = payloadAnomalyScore
        , ssComposite      = clamp composite
        }