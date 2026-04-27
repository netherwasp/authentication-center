-module(udp_rx_gateway1).
-behaviour(gen_statem).

-export([stop/0, start_link/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).
-record(record, {socket, ip, port}).

stop() ->
    gen_statem:stop(?MODULE).

start_link() ->
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []).

init([Ip_address]) ->
    RX1_port = 50040,
    io:format("RX1_GW started~n"),
    {ok, wait, #record{ip = Ip_address, port = RX1_port}, {next_event, cast, ip_update}}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.

handle_event(cast, ip_update, wait, Rx1) ->
    {ok, RX1_GW_Socket} = gen_udp:open(Rx1#record.port, [{ip, Rx1#record.ip}, binary]),
    self() ! rx_receive,
    {next_state, socket_open, Rx1#record{socket = RX1_GW_Socket}};

handle_event(info, rx_receive, socket_open, Rx1) ->
  receive
    {udp, Socket, Host, _Port, Packet} ->
        io:format("RX1 received~n"),
        io:format("Socket: ~lp~n", [Socket]),
        io:format("Host: ~lp~n", [Host]),
        % gen_statem:cast({global, app_auth_center_handler}, {sender_ip_save, Host}),
        <<AAD:220/bytes, Tag:16/bytes, AES_Encrypted_message/bitstring>> = Packet,
        <<_Temp_ids:96/bytes, Message_rand:96/bytes, _Sequence_number:2/bytes, _Message_type:8/bytes, _Message_size:8/bytes, _Reserved:10/bytes>> = AAD,
        <<Message_rand1:128, Message_rand2:128, Message_rand3:128, Message_rand4:128, Message_rand5:128, Message_rand6:128>> = Message_rand,
        Message_rand_parsed = [Message_rand1, Message_rand2, Message_rand3, Message_rand4, Message_rand5, Message_rand6],
        gen_statem:cast({global, app_auth_center_handler},  {Host, AAD, Tag, AES_Encrypted_message, Message_rand_parsed}),
        self() ! rx_receive,
        {keep_state, Rx1}
  after
    30000 ->
        % io:format("re-establishing...~n"),
        gen_udp:close(Rx1#record.socket),
        {next_state, wait, Rx1, {next_event, cast, ip_update}}
  end;


handle_event(_EventType, _EventContent, _State, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, _Data) ->
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.
