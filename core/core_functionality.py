import json
import xml.etree.ElementTree as ET
from typing import Dict, Any, Union
import logging
from pathlib import Path

class OSCALError(Exception):
    """Base exception class for OSCAL-related errors"""
    pass

class FileFormatError(OSCALError):
    """Raised when file format is invalid"""
    pass

class ValidationError(OSCALError):
    """Raised when OSCAL validation fails"""
    pass

def setup_logging(log_level: str = 'INFO') -> None:
    """Configure logging for the application"""
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

def validate_oscal_type(data: Dict[str, Any]) -> str:
    """
    Determine the type of OSCAL document
    
    Returns:
        str: One of 'ssp', 'poam', 'sap', or 'unknown'
    """
    if "system-security-plan" in data:
        return "ssp"
    elif "plan-of-action-and-milestones" in data:
        return "poam"
    elif "assessment-plan" in data:
        return "sap"
    return "unknown"

def load_xml_file(file_path: str) -> ET.Element:
    """
    Load and parse an XML file
    
    Args:
        file_path: Path to XML file
        
    Returns:
        Parsed XML root element
        
    Raises:
        FileFormatError: If XML is invalid
    """
    try:
        tree = ET.parse(file_path)
        return tree.getroot()
    except ET.ParseError as e:
        raise FileFormatError(f"Invalid XML format: {str(e)}")
    except Exception as e:
        raise FileFormatError(f"Error parsing XML: {str(e)}")

def load_json_file(file_path: str) -> Dict[str, Any]:
    """
    Load and parse a JSON file
    
    Args:
        file_path: Path to JSON file
        
    Returns:
        Dict containing parsed JSON data
        
    Raises:
        FileFormatError: If JSON is invalid
    """
    try:
        with open(file_path, 'r') as file:
            return json.load(file)
    except json.JSONDecodeError as e:
        raise FileFormatError(f"Invalid JSON format: {str(e)}")
    except Exception as e:
        raise FileFormatError(f"Error parsing JSON: {str(e)}")

def load_file(file_path: str) -> Union[Dict[str, Any], ET.Element]:
    """
    Load and validate a file based on its extension
    
    Args:
        file_path: Path to the file
        
    Returns:
        Parsed file content (JSON dict or XML root)
        
    Raises:
        FileNotFoundError: If file doesn't exist
        FileFormatError: If file format is invalid
        ValidationError: If content is not valid
    """
    try:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
            
        # Handle file based on extension
        if path.suffix.lower() in ['.xml']:
            data = load_xml_file(file_path)
            logging.info(f"Successfully loaded XML from {file_path}")
            return data
        elif path.suffix.lower() in ['.json', '.oscal']:
            data = load_json_file(file_path)
            
            # Validate if it's an OSCAL file
            doc_type = validate_oscal_type(data)
            if doc_type != "unknown":
                logging.info(f"Successfully loaded OSCAL {doc_type.upper()} from {file_path}")
            else:
                logging.info(f"Successfully loaded JSON from {file_path}")
                
            return data
        else:
            raise FileFormatError(f"Unsupported file type: {path.suffix}")
            
    except Exception as e:
        logging.error(f"Error loading file {file_path}: {str(e)}")
        raise

def get_metadata(oscal_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract metadata from any OSCAL document type"""
    doc_type = validate_oscal_type(oscal_data)
    
    if doc_type == "unknown":
        return None
        
    try:
        if doc_type == "ssp":
            return oscal_data["system-security-plan"]["metadata"]
        elif doc_type == "poam":
            return oscal_data["plan-of-action-and-milestones"]["metadata"]
        elif doc_type == "sap":
            return oscal_data["assessment-plan"]["metadata"]
    except KeyError:
        logging.warning("Metadata section not found in document")
        return None