module CSVReader
  ( FlowRow(..)
  , parseFlowRow
  , readCSVFile
  ) where

import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BSC

data FlowRow = FlowRow
    { frHeaderLen   :: Double
    , frProtoType   :: Double
    , frTTL         :: Double
    , frRate        :: Double
    , frFinFlag     :: Double
    , frSynFlag     :: Double
    , frRstFlag     :: Double
    , frPshFlag     :: Double
    , frAckFlag     :: Double
    , frEceFlag     :: Double
    , frCwrFlag     :: Double
    , frAckCount    :: Double
    , frSynCount    :: Double
    , frFinCount    :: Double
    , frRstCount    :: Double
    , frHTTP        :: Double
    , frHTTPS       :: Double
    , frDNS         :: Double
    , frTelnet      :: Double
    , frSMTP        :: Double
    , frSSH         :: Double
    , frIRC         :: Double
    , frTCP         :: Double
    , frUDP         :: Double
    , frDHCP        :: Double
    , frARP         :: Double
    , frICMP        :: Double
    , frIGMP        :: Double
    , frIPv         :: Double
    , frLLC         :: Double
    , frTotSum      :: Double
    , frMin         :: Double
    , frMax         :: Double
    , frAvg         :: Double
    , frStd         :: Double
    , frTotSize     :: Double
    , frIAT         :: Double
    , frNumber      :: Double
    , frVariance    :: Double
    } deriving (Show)

parseDouble :: String -> Double
parseDouble s =
    case reads s of
        [(val, "")] -> val
        [(val, _)]  -> val
        _           -> 0.0

parseFlowRow :: [String] -> Maybe FlowRow
parseFlowRow fields =
    if length fields /= 39
    then Nothing
    else Just $ FlowRow
        (parseDouble (fields !! 0))
        (parseDouble (fields !! 1))
        (parseDouble (fields !! 2))
        (parseDouble (fields !! 3))
        (parseDouble (fields !! 4))
        (parseDouble (fields !! 5))
        (parseDouble (fields !! 6))
        (parseDouble (fields !! 7))
        (parseDouble (fields !! 8))
        (parseDouble (fields !! 9))
        (parseDouble (fields !! 10))
        (parseDouble (fields !! 11))
        (parseDouble (fields !! 12))
        (parseDouble (fields !! 13))
        (parseDouble (fields !! 14))
        (parseDouble (fields !! 15))
        (parseDouble (fields !! 16))
        (parseDouble (fields !! 17))
        (parseDouble (fields !! 18))
        (parseDouble (fields !! 19))
        (parseDouble (fields !! 20))
        (parseDouble (fields !! 21))
        (parseDouble (fields !! 22))
        (parseDouble (fields !! 23))
        (parseDouble (fields !! 24))
        (parseDouble (fields !! 25))
        (parseDouble (fields !! 26))
        (parseDouble (fields !! 27))
        (parseDouble (fields !! 28))
        (parseDouble (fields !! 29))
        (parseDouble (fields !! 30))
        (parseDouble (fields !! 31))
        (parseDouble (fields !! 32))
        (parseDouble (fields !! 33))
        (parseDouble (fields !! 34))
        (parseDouble (fields !! 35))
        (parseDouble (fields !! 36))
        (parseDouble (fields !! 37))
        (parseDouble (fields !! 38))

readCSVFile :: FilePath -> IO [FlowRow]
readCSVFile path = do
    content <- BS.readFile path
    let lines' = BSC.lines content
    let dataLines = case lines' of
                        [] -> []
                        (_:rest) -> rest
    let rows = map (\l -> parseFlowRow (map BSC.unpack (BSC.split ',' l))) dataLines
    let validRows = foldr (\r acc -> case r of 
                                         Just val -> val : acc
                                         Nothing -> acc) [] rows
    return validRows
