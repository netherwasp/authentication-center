-module(udp_rx_handler).
-behaviour(gen_statem).

-export([stop/0, start_link/0, open/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).
-record(record, {port, socket, ip}).

stop() ->
    gen_statem:stop(?MODULE).

start_link() ->
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []).

open() -> 
    gen_statem:cast({global, ?MODULE}, rx_open).

init(_Args) -> 
    io:format("RX_handler started ~n"),
    % gen_statem:cast({global, udp_tx_handler}, {ip_update, Source_ip, RX_port}),
    {ok, wait, #record{}, {next_event, cast, ip_update}}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.

handle_event(cast, ip_update, wait, Rx) ->
    {ok, Addrs} = inet:getifaddrs(),
    Source_ip = hd([Addr || {_, Opts} <- Addrs, {addr, Addr} <- Opts,size(Addr) == 4, Addr =/= {127,0,0,1}]),
    {ok, RX_handler_socket} = gen_udp:open(0, [{ip, Source_ip}, binary]),
    {ok, RX_port} = inet:port(RX_handler_socket),
    gen_statem:cast({global, udp_tx_handler}, {ip_update, Source_ip, RX_port}),
    self() ! rx_receive,
    {keep_state, Rx#record{socket = RX_handler_socket, ip = Source_ip}, {next_event, cast, rx_open}};

handle_event(info, rx_receive, wait, Rx) ->
    receive
        {udp, Socket, Destination_ip, _Port, <<"user_registered">>} ->
            io:format("Socket: ~lp~n", [Socket]),
            io:format("Host: ~lp~n", [Destination_ip]),
            io:format("Message: ~p~n", [binary_to_list(<<"user_registered">>)]),
            self() ! rx_receive,
            {next_state, wait, Rx};

        {udp, Socket, Destination_ip, _Port, Packet} ->
            io:format("Socket: ~lp~n", [Socket]),
            io:format("Host: ~lp~n", [Destination_ip]),
            
            % io:format("Packet: ~lp~n", [Packet]),
            % io:format("RX_port: ~lp~n", [Port]),
            <<AAD:220/bytes, Tag:16/bytes, AES_Encrypted_message/bitstring>> = Packet,
            <<Temp_ids:96/bytes, Message_rand:96/bytes, _Sequence_number:2/bytes, Message_type:8/bytes, _Message_size:8/bytes, _Reserved:10/bytes>> = AAD, 
            <<Message_rand1:128, Message_rand2:128, Message_rand3:128, Message_rand4:128, Message_rand5:128, Message_rand6:128>> = Message_rand,
            Message_rand_parsed = [Message_rand1, Message_rand2, Message_rand3, Message_rand4, Message_rand5, Message_rand6],
            <<ID1:32/bytes, ID2:32/bytes, ID3:32/bytes>>= Temp_ids,
            case Message_type of
                <<"00000000">> -> 
                    gen_statem:cast({global, client_event_handler}, {app_authenticated, [ID1,ID2,ID3], Destination_ip, AAD, Tag, AES_Encrypted_message, Message_rand_parsed});
                <<"FFFFFFFF">> -> 
                    gen_statem:cast({global, client_event_handler}, {user_authenticated, [ID1,ID2,ID3], Destination_ip, AAD, Tag, AES_Encrypted_message, Message_rand_parsed})
            end,
            self() ! rx_receive,
            {next_state, wait, Rx}
            % end
    after
        30000 ->
            % io:format("re-establishing...~n"),
            gen_udp:close(Rx#record.socket),
            {next_state, wait, Rx, {next_event, cast, ip_update}}
    end;    



handle_event(_EventType, _EventContent, _State, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, _Data) ->
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.
