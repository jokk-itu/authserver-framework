namespace AuthServer.Tests.Core;

public class AuthorizationDetailTypeConstants
{
    public const string OpenId = "openid";
    public const string Profile = "profile";

    public static readonly string[] AuthorizationDetailTypes = [OpenId, Profile];
}