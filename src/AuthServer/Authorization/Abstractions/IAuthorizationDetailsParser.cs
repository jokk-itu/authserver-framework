using AuthServer.Authorization.Models;

namespace AuthServer.Authorization.Abstractions;

internal interface IAuthorizationDetailsParser
{
    /// <summary>
    /// 
    /// </summary>
    /// <param name="authorizationDetails"></param>
    /// <returns></returns>
    AuthorizationDetailsDto ParseAuthorizationDetails(string authorizationDetails);
}