module CSVWriter
  ( writeEnrichedCSV
  , writeCSVHeader
  , writeCSVRows
  ) where

import System.IO
import CSVReader
import Features.Stealthy
import Data.List (intercalate)

csvHeader :: String
csvHeader = "Header_Length,Protocol_Type,Time_To_Live,Rate,fin_flag_number,syn_flag_number,rst_flag_number,psh_flag_number,ack_flag_number,ece_flag_number,cwr_flag_number,ack_count,syn_count,fin_count,rst_count,HTTP,HTTPS,DNS,Telnet,SMTP,SSH,IRC,TCP,UDP,DHCP,ARP,ICMP,IGMP,IPv,LLC,Tot_sum,Min,Max,AVG,Std,Tot_size,IAT,Number,Variance,stealthy_beaconing_score,stealthy_low_rate_score,stealthy_dns_tunnel_score,stealthy_payload_anomaly_score,stealthy_composite_score,label"

-- Write just the header line to an already-open handle
writeCSVHeader :: Handle -> IO ()
writeCSVHeader handle = hPutStrLn handle csvHeader

-- Write rows to an already-open handle (no header)
writeCSVRows :: Handle -> [(FlowRow, StealthyScores, String)] -> IO ()
writeCSVRows handle records = mapM_ (writeRow handle) records

-- All-in-one: open file, write header + all rows, close
writeEnrichedCSV :: FilePath -> [(FlowRow, StealthyScores, String)] -> IO ()
writeEnrichedCSV path records =
    withFile path WriteMode $ \handle -> do
        hSetEncoding handle utf8
        writeCSVHeader handle
        writeCSVRows handle records

writeRow :: Handle -> (FlowRow, StealthyScores, String) -> IO ()
writeRow handle (fr, ss, label) = do
    let fields =
            [ show (frHeaderLen fr)
            , show (frProtoType fr)
            , show (frTTL fr)
            , show (frRate fr)
            , show (frFinFlag fr)
            , show (frSynFlag fr)
            , show (frRstFlag fr)
            , show (frPshFlag fr)
            , show (frAckFlag fr)
            , show (frEceFlag fr)
            , show (frCwrFlag fr)
            , show (frAckCount fr)
            , show (frSynCount fr)
            , show (frFinCount fr)
            , show (frRstCount fr)
            , show (frHTTP fr)
            , show (frHTTPS fr)
            , show (frDNS fr)
            , show (frTelnet fr)
            , show (frSMTP fr)
            , show (frSSH fr)
            , show (frIRC fr)
            , show (frTCP fr)
            , show (frUDP fr)
            , show (frDHCP fr)
            , show (frARP fr)
            , show (frICMP fr)
            , show (frIGMP fr)
            , show (frIPv fr)
            , show (frLLC fr)
            , show (frTotSum fr)
            , show (frMin fr)
            , show (frMax fr)
            , show (frAvg fr)
            , show (frStd fr)
            , show (frTotSize fr)
            , show (frIAT fr)
            , show (frNumber fr)
            , show (frVariance fr)
            , show (ssBeaconing ss)
            , show (ssLowRate ss)
            , show (ssDNSTunnel ss)
            , show (ssPayloadAnomaly ss)
            , show (ssComposite ss)
            , quote label
            ]
        line = intercalate "," fields
    hPutStrLn handle line

quote :: String -> String
quote s = if ',' `elem` s then "\"" ++ s ++ "\"" else s