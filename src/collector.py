
import subprocess
import json


def collect_windows_events(max_events=100, after=None):

    if not isinstance(max_events, int) or not 1 <= max_events <= 10000:
        raise ValueError("max_events must be between 1 and 10000")

    if after is not None and (type(after) is not int or after < 0):
        raise ValueError("Invalid event checkpoint")
    query = "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625}"
    if after is not None:
        query = (
            "Get-WinEvent -LogName Security -Oldest -FilterXPath "
            f"'*[System[(EventID=4624 or EventID=4625) and EventRecordID > {after}]]'"
        )
    command = f"""
    $ErrorActionPreference = 'Stop'
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8

    try {{
        $null = Get-WinEvent -ListLog Security -ErrorAction Stop
        $events = @(
            {query} -MaxEvents {max_events} -ErrorAction Stop
        )

        $xmlLogs = @($events | ForEach-Object {{ $_.ToXml() }})

        ConvertTo-Json -InputObject $xmlLogs -Compress
    }}
    catch {{
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') {{
            Write-Output '[]'
            exit 0
        }}
        [Console]::Error.WriteLine($_.Exception.Message)
        exit 1
    }}
    """

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            timeout=60,
            encoding="utf-8",
            errors="replace"
        )

        if result.returncode != 0:
            raise RuntimeError(
                result.stderr.strip()
                or f"PowerShell failed with exit code {result.returncode}"
            )

        output = result.stdout.strip()

        if not output:
            return []

        logs = json.loads(output)

        if isinstance(logs, str):
            logs = [logs]

        return logs

    except subprocess.TimeoutExpired:
        raise RuntimeError("Windows log collection timed out.")

    except json.JSONDecodeError as error:
        raise RuntimeError(f"Invalid JSON returned by PowerShell: {error}")


if __name__ == "__main__":

    try:
        print("\nWINDOWS SECURITY LOG COLLECTOR")
        print("=" * 40)

        logs = collect_windows_events(100)

        print("Collection successful!")
        print("Total events:", len(logs))

        for index, log in enumerate(logs[:3], start=1):
            print(f"\nEvent {index}:")
            print(log[:500])

    except Exception as error:
        print("\nCOLLECTION FAILED!")
        print("Reason:", error)
