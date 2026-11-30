using ParadiseVPN.Core.Configuration;

namespace ParadiseVPN.Core.Security;

public sealed class HwidProvider
{
    private string? _id;

    public string GetOrCreate()
    {
        if (_id is not null)
            return _id;
        _id = Preferences.Read("Hwid");
        if (!string.IsNullOrWhiteSpace(_id))
            return _id;
        _id = Guid.NewGuid().ToString("N");
        Preferences.Write("Hwid", _id);
        return _id;
    }
}
