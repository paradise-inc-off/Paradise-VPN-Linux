using System.Net;
using ParadiseVPN.App;

namespace ParadiseVPN.Core.Networking;

public class CabinetApiException(string message, HttpStatusCode statusCode = 0) : Exception(message)
{
    public HttpStatusCode StatusCode { get; } = statusCode;
}

internal sealed class SessionExpiredException() : CabinetApiException(
    AppLanguage.Text("Сессия истекла. Войдите снова.", "Your session has expired. Sign in again."), HttpStatusCode.Unauthorized);
