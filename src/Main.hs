module Main where

import System.Directory (doesDirectoryExist, listDirectory, createDirectoryIfMissing)
import System.FilePath ((</>), dropExtension)
import Control.Monad (forM_)
import Data.List (isSuffixOf)
import Data.Char (isDigit)
import System.Exit (die)
import System.IO
import Control.Exception (evaluate)

import CSVReader
import Features.Stealthy
import CSVWriter

-- Strip trailing digits from a label so that
-- "DDoS-ICMP_Flood1", "DDoS-ICMP_Flood26" etc. all become "DDoS-ICMP_Flood"
-- "BenignTraffic1", "BenignTraffic2" etc. all become "BenignTraffic"
-- Labels with no trailing digits (e.g. "XSS") are unchanged.
normalizeLabel :: String -> String
normalizeLabel s = reverse (dropWhile (\c -> isDigit c || c == '-') (reverse s))

processDatasetFolder :: FilePath -> FilePath -> IO ()
processDatasetFolder baseDir folderName = do
    let folderPath = baseDir </> folderName
    entries <- listDirectory folderPath
    let pcapFiles = filter (\f -> ".pcap.csv" `isSuffixOf` f) entries

    if null pcapFiles
        then putStrLn $ "Folder " ++ folderName ++ " contains no .pcap.csv files."
        else do
            putStrLn $ "Processing dataset " ++ folderName ++ "..."
            createDirectoryIfMissing True "output"
            let outputPath = "output" </> ("output_" ++ folderName ++ ".csv")

            withFile outputPath WriteMode $ \handle -> do
                hSetEncoding handle utf8
                hSetBuffering handle (BlockBuffering (Just 65536))
                writeCSVHeader handle
                totalRows <- foldIO 0 pcapFiles $ \acc filename -> do
                    let fullPath = folderPath </> filename
                        rawLabel  = dropExtension (dropExtension filename)
                        label     = normalizeLabel rawLabel
                    rows <- readCSVFile fullPath
                    -- Force strict evaluation before writing
                    n <- evaluate (length rows)
                    let triples = map (\r -> (r, computeStealthy r, label)) rows
                    writeCSVRows handle triples
                    -- Flush after each file so GC can reclaim memory
                    hFlush handle
                    putStrLn $ "  [file] " ++ filename ++ " -> " ++ show n ++ " rows (label: " ++ label ++ ")"
                    hFlush stdout
                    return (acc + n)
                putStrLn $ "Processed " ++ folderName ++ ": " ++ show totalRows ++ " flows -> " ++ outputPath

-- Helper: strict left fold over a list in IO
foldIO :: a -> [b] -> (a -> b -> IO a) -> IO a
foldIO acc [] _ = return acc
foldIO acc (x:xs) f = do
    acc' <- f acc x
    _ <- evaluate acc'
    foldIO acc' xs f

main :: IO ()
main = do
    let datasetsBase = "datasets"
    exists <- doesDirectoryExist datasetsBase
    if not exists
        then die $ "Error: `" ++ datasetsBase ++ "` directory does not exist."
        else do
            entries <- listDirectory datasetsBase
            forM_ entries $ \entry -> do
                let fullPath = datasetsBase </> entry
                isDir <- doesDirectoryExist fullPath
                if isDir
                    then processDatasetFolder datasetsBase entry
                    else return ()
            putStrLn "Done."