using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace ParadiseVPN.App.ViewModels;

public sealed class RunningApplicationItem : INotifyPropertyChanged
{
    private bool _isSelected;

    public RunningApplicationItem(string processName, string? executablePath, bool isSelected)
    {
        ProcessName = processName;
        ExecutablePath = executablePath ?? "";
        _isSelected = isSelected;
    }

    public string ProcessName { get; }
    public string DisplayName => ProcessName;
    public string ExecutablePath { get; }
    public string Description => string.IsNullOrWhiteSpace(ExecutablePath) ? "Запущенное приложение" : ExecutablePath;

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (_isSelected == value)
                return;
            _isSelected = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected)));
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;
}
