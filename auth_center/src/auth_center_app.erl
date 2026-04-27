%%%-------------------------------------------------------------------
%% @doc auth_center public API
%% @end
%%%-------------------------------------------------------------------

-module(auth_center_app).

-behaviour(application).

-export([start/2, stop/1]).

start(_StartType, _StartArgs) ->
    app_auth_center_handler:start(),
    user_auth_center_handler:start(),
    auth_center_sup:start_link().

stop(_State) ->
    ok.

%% internal functions
