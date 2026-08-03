from unittest.mock import patch, MagicMock
from datetime import datetime
import sys
from report import main

@patch("report.fetch_ecr_images")
@patch("report.fetch_all_ecr_repos")
@patch("report.fetch_findings")
@patch("report.get_account_id")
@patch("report.datetime")
@patch("report.write_report")
def test_main_uses_default_filename(mock_write, mock_datetime, mock_get_account_id,
                                     mock_fetch_findings, mock_fetch_all_ecr_repos,
                                     mock_fetch_ecr_images):
    # Setup
    mock_get_account_id.return_value = "111222333444"

    # Mock datetime.now()
    mock_now = MagicMock()
    mock_now.strftime.return_value = "260309-1430"
    mock_datetime.now.return_value = mock_now

    # No findings, no repos to look up in ECR, and no ECR image details -
    # session.client(...) must never be reached with real (ambient) credentials.
    mock_fetch_findings.return_value = []
    mock_fetch_all_ecr_repos.return_value = set()
    mock_fetch_ecr_images.return_value = {}

    # Run main with no arguments (which means no --output)
    sys.argv = ["report.py"]
    main()
    
    # Verify the output filename passed to write_report
    # The default should be 111222333444-inspector-report-260309-1430.xlsx
    expected_filename = "111222333444-inspector-report-260309-1430.xlsx"
    
    # check that write_report was called twice (main + latest-image report)
    assert mock_write.call_count == 2
    actual_filename = mock_write.call_args_list[0][0][0]
    assert actual_filename == expected_filename
    latest_filename = mock_write.call_args_list[1][0][0]
    assert latest_filename == "111222333444-inspector-report-260309-1430-latest.xlsx"
