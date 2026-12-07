import os
import glob
from backend.models.malware_model import MalwareModel

def scan_directory_live(directory_path, model: MalwareModel, limit=50):
    """
    Recursively scans a directory for executable files (.exe, .dll) 
    and predicts whether they are malicious or benign.

    Args:
        directory_path (str): The path to the directory to scan.
        model (MalwareModel): The initialized MalwareModel instance.
        limit (int): Maximum number of files to process to prevent freezing.

    Returns:
        list: A list of dictionaries containing file paths and their prediction results.
    """
    results = []
    
    if not os.path.exists(directory_path) or not os.path.isdir(directory_path):
        return {"error": f"Invalid directory path: {directory_path}"}
        
    # Find all .exe and .dll files recursively
    search_pattern_exe = os.path.join(directory_path, "**", "*.exe")
    search_pattern_dll = os.path.join(directory_path, "**", "*.dll")
    
    files = glob.glob(search_pattern_exe, recursive=True) + glob.glob(search_pattern_dll, recursive=True)
    
    if not files:
        return {"status": "success", "results": [], "message": "No executable files found."}
        
    # Process up to `limit` files
    for file_path in files[:limit]:
        try:
            prediction = model.predict(file_path)
            if "error" not in prediction:
                results.append({
                    "file_path": file_path,
                    "prediction": prediction["prediction"],
                    "probability_malicious": prediction["probability_malicious"]
                })
        except Exception as e:
            # Skip unreadable files
            continue
            
    # Calculate Summary Stats
    malware_count = sum(1 for r in results if r["prediction"] == "Malicious")
    benign_count = len(results) - malware_count
    
    return {
        "status": "success",
        "total_scanned": len(results),
        "malware_found": malware_count,
        "benign_found": benign_count,
        "results": results
    }
